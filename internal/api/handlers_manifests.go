package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/blobintegrity"
	"github.com/dvorinka/hexu/internal/deps"
	"github.com/dvorinka/hexu/internal/inventory"
	"github.com/dvorinka/hexu/internal/provider"
	"github.com/dvorinka/hexu/internal/store"
)

type manifestBlobOutcome struct {
	blob   *store.RepositoryBlob
	status string
	error  string
}

const (
	manifestFetchWorkers  = 4
	manifestFetchTotalCap = 128 << 20
)

// ingestManifestBlobs fetches only dependency-file blobs discovered in the
// tree snapshot. Already-stored blobs are bulk-checked in one query and the
// missing ones are fetched by a bounded worker pool under a total byte cap.
// Fetches are content-addressed: repeated blobs are reused, oversized files
// are skipped before download, and package-manager code is never executed.
func (s *Server) ingestManifestBlobs(ctx context.Context, orgID uuid.UUID, project store.Project, snapshotID uuid.UUID, client provider.RepoClient) error {
	entries, err := s.Store.RepositoryDependencyEntries(ctx, orgID, snapshotID)
	if err != nil {
		return fmt.Errorf("load dependency entries for blob ingestion: %w", err)
	}
	maxBytes := s.Cfg.ManifestMaxBytes

	type plan struct {
		entry   store.RepositoryFileEntry
		blobSHA string
		outcome *manifestBlobOutcome // terminal precomputed outcome, if set
	}
	plans := make([]plan, 0, len(entries))
	needed := map[string]bool{}
	var neededList []string
	for _, entry := range entries {
		pl := plan{entry: entry}
		switch {
		case entry.EntryType != "blob" || strings.TrimSpace(entry.BlobSHA) == "":
			pl.outcome = &manifestBlobOutcome{status: "error", error: "dependency entry has no blob sha"}
		default:
			blobSHA, canonErr := blobintegrity.CanonicalGitBlobSHA(entry.BlobSHA)
			switch {
			case canonErr != nil:
				pl.outcome = &manifestBlobOutcome{status: "error", error: canonErr.Error()}
			case entry.SizeBytes != nil && *entry.SizeBytes > maxBytes:
				pl.outcome = &manifestBlobOutcome{status: "skipped", error: fmt.Sprintf("blob size %d exceeds manifest ingestion limit %d", *entry.SizeBytes, maxBytes)}
			default:
				pl.blobSHA = blobSHA
				if !needed[blobSHA] {
					needed[blobSHA] = true
					neededList = append(neededList, blobSHA)
				}
			}
		}
		plans = append(plans, pl)
	}

	existing, err := s.Store.RepositoryBlobsBySHA(ctx, orgID, project.Provider, neededList)
	if err != nil {
		return fmt.Errorf("bulk-check stored manifest blobs: %w", err)
	}
	var missing []string
	for _, sha := range neededList {
		if _, ok := existing[sha]; !ok {
			missing = append(missing, sha)
		}
	}
	fetched := s.fetchMissingManifestBlobs(ctx, orgID, project, client, missing, maxBytes)

	fetchErrors := []string{}
	for _, pl := range plans {
		entry := pl.entry
		outcome := manifestBlobOutcome{}
		switch {
		case pl.outcome != nil:
			outcome = *pl.outcome
		case existing[pl.blobSHA].ID != uuid.Nil:
			blob := existing[pl.blobSHA]
			outcome = manifestBlobOutcome{blob: &blob, status: "fetched"}
		default:
			outcome = fetched[pl.blobSHA]
		}
		var blobID *uuid.UUID
		if outcome.blob != nil {
			blobID = &outcome.blob.ID
		}
		ingestion, err := s.Store.PutManifestFileIngestion(ctx, store.ManifestFileIngestion{
			OrgID: orgID, SnapshotID: snapshotID, FileEntryID: entry.ID,
			RepositoryBlobID: blobID, Status: outcome.status, Error: outcome.error, MaxBytes: maxBytes,
		})
		if err != nil {
			return fmt.Errorf("persist manifest ingestion for %s: %w", entry.Path, err)
		}
		if needsDependencyParse(ingestion, entry) {
			job, _, err := s.Store.EnqueueDependencyParseJob(ctx, orgID, project.ID, ingestion.ID)
			if err != nil {
				return fmt.Errorf("enqueue dependency parse for %s: %w", entry.Path, err)
			}
			if err := s.Store.SetManifestParseQueued(ctx, ingestion.ID, job.ID); err != nil {
				return fmt.Errorf("mark dependency parse queued for %s: %w", entry.Path, err)
			}
		}
		if entry.FileKind == "config-candidate" && ingestion.Status == "fetched" && outcome.blob != nil {
			configType := inventory.ConfirmIaCConfigType(outcome.blob.Content)
			resolvedKind := "other"
			if configType != "" {
				resolvedKind = "config"
			}
			if err := s.Store.ResolveConfigCandidate(ctx, entry.ID, resolvedKind, configType); err != nil && !errors.Is(err, store.ErrConflict) {
				return fmt.Errorf("resolve config candidate %s: %w", entry.Path, err)
			}
		}
		if ingestion.Status == "error" {
			fetchErrors = append(fetchErrors, entry.Path+": "+ingestion.Error)
		}
	}
	if len(fetchErrors) > 0 {
		if len(fetchErrors) > 3 {
			fetchErrors = fetchErrors[:3]
		}
		return fmt.Errorf("manifest blob ingestion incomplete: %s", strings.Join(fetchErrors, "; "))
	}
	return nil
}

// fetchMissingManifestBlobs downloads each missing blob on a bounded worker
// pool, enforcing a total decoded-byte cap across the batch, and persists
// the validated blobs. Outcomes are per-SHA; fetch failures are recorded as
// error outcomes, never as fatal errors, matching sequential ingestion.
func (s *Server) fetchMissingManifestBlobs(ctx context.Context, orgID uuid.UUID, project store.Project, client provider.RepoClient, missing []string, maxBytes int64) map[string]manifestBlobOutcome {
	out := make(map[string]manifestBlobOutcome, len(missing))
	if len(missing) == 0 {
		return out
	}
	owner, repoName, ok := provider.SplitRepoFullName(project.RepoFullName)
	if !ok {
		for _, sha := range missing {
			out[sha] = manifestBlobOutcome{status: "error", error: "project repository full name is invalid"}
		}
		return out
	}
	idxCh := make(chan int)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var totalBytes atomic.Int64
	workers := manifestFetchWorkers
	if len(missing) < workers {
		workers = len(missing)
	}
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range idxCh {
				sha := missing[i]
				outcome := s.fetchOneManifestBlob(ctx, orgID, project, client, owner, repoName, sha, maxBytes, &totalBytes)
				mu.Lock()
				out[sha] = outcome
				mu.Unlock()
			}
		}()
	}
send:
	for i := range missing {
		select {
		case <-ctx.Done():
			break send
		case idxCh <- i:
		}
	}
	close(idxCh)
	wg.Wait()
	return out
}

func (s *Server) fetchOneManifestBlob(ctx context.Context, orgID uuid.UUID, project store.Project, client provider.RepoClient, owner, repoName, blobSHA string, maxBytes int64, totalBytes *atomic.Int64) manifestBlobOutcome {
	remote, fetchErr := client.GetBlob(ctx, owner, repoName, blobSHA)
	if fetchErr != nil {
		return manifestBlobOutcome{status: "error", error: "fetch blob: " + fetchErr.Error()}
	}
	if remote.SHA != "" && !strings.EqualFold(remote.SHA, blobSHA) {
		return manifestBlobOutcome{
			status: "error",
			error:  fmt.Sprintf("%s returned blob sha %s for requested blob %s", project.Provider, remote.SHA, blobSHA),
		}
	}
	if remote.Encoding != "base64" {
		return manifestBlobOutcome{status: "skipped", error: fmt.Sprintf("unsupported blob encoding %q", remote.Encoding)}
	}
	content, err := blobintegrity.DecodeGitHubBase64(remote.Content)
	if err != nil {
		return manifestBlobOutcome{status: "error", error: err.Error()}
	}
	size := int64(len(content))
	if remote.Size > 0 && remote.Size != size {
		return manifestBlobOutcome{
			status: "error",
			error:  fmt.Sprintf("%s blob size %d does not match decoded size %d", project.Provider, remote.Size, size),
		}
	}
	if size > maxBytes {
		return manifestBlobOutcome{
			status: "skipped",
			error:  fmt.Sprintf("decoded blob size %d exceeds manifest ingestion limit %d", size, maxBytes),
		}
	}
	if totalBytes.Add(size) > manifestFetchTotalCap {
		return manifestBlobOutcome{
			status: "error",
			error:  fmt.Sprintf("manifest fetch byte budget %d exceeded", int64(manifestFetchTotalCap)),
		}
	}
	if _, err := blobintegrity.ValidateGitBlobSHA(blobSHA, content); err != nil {
		return manifestBlobOutcome{status: "error", error: err.Error()}
	}
	blob, err := s.Store.PutRepositoryBlob(ctx, store.RepositoryBlob{
		OrgID: orgID, Provider: project.Provider, BlobSHA: blobSHA, SizeBytes: size,
		Content: content, ContentSHA256: blobintegrity.ContentSHA256(content), Encoding: remote.Encoding,
		FetchedAt: time.Now(),
	})
	if err != nil {
		return manifestBlobOutcome{status: "error", error: fmt.Sprintf("persist fetched blob: %v", err)}
	}
	return manifestBlobOutcome{blob: &blob, status: "fetched"}
}

// needsDependencyParse reports whether a fetched dependency file needs a new parse
// under the current deps.ParserVersion, re-queuing legacy parser/1 results on resync.
func needsDependencyParse(ingestion store.ManifestFileIngestion, entry store.RepositoryFileEntry) bool {
	if ingestion.Status != "fetched" || entry.FileKind == "config" || entry.FileKind == "config-candidate" {
		return false
	}
	switch ingestion.ParserStatus {
	case "queued":
		return false
	case "not_requested":
		return true
	default:
		return ingestion.ParserDetail != deps.ParserVersion && !strings.HasPrefix(ingestion.ParserDetail, deps.ParserVersion+" ")
	}
}

// performDependencyParse validates immutable blob evidence, parses it without
// executing package-manager code, and stores only the normalized facts the file
// itself proves. Unsupported formats complete as unsupported instead of looping.
func (s *Server) performDependencyParse(ctx context.Context, job store.Job) error {
	var payload struct {
		ManifestIngestionID string `json:"manifest_ingestion_id"`
	}
	if err := json.Unmarshal(job.Payload, &payload); err != nil {
		return err
	}
	ingestionID, err := uuid.Parse(payload.ManifestIngestionID)
	if err != nil {
		return err
	}
	ingestion, err := s.Store.ManifestIngestionByID(ctx, job.OrgID, ingestionID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	result := func(status, parseErr, detail string) error {
		return s.Store.SetManifestParseResult(ctx, ingestion.ID, job.ID, status, parseErr, detail)
	}
	clearRows := func() error {
		return s.Store.ReplaceDependencyOccurrences(ctx, ingestion, nil)
	}
	if ingestion.Status != "fetched" || ingestion.RepositoryBlobID == nil {
		return result("error", "manifest blob is not ingested", "")
	}
	blob, err := s.Store.RepositoryBlobByID(ctx, job.OrgID, *ingestion.RepositoryBlobID)
	if errors.Is(err, store.ErrNotFound) {
		return result("error", "manifest blob record is missing", "")
	}
	if err != nil {
		return err
	}
	if len(blob.Content) == 0 && blob.SizeBytes != 0 {
		return result("error", "manifest blob content is not available", "")
	}
	if err := blobintegrity.ValidateContentSHA256(blob.Content, blob.ContentSHA256); err != nil {
		if clearErr := clearRows(); clearErr != nil {
			return clearErr
		}
		return result("error", err.Error(), "")
	}
	if _, err := blobintegrity.ValidateGitBlobSHA(blob.BlobSHA, blob.Content); err != nil {
		if clearErr := clearRows(); clearErr != nil {
			return clearErr
		}
		return result("error", err.Error(), "")
	}
	entry, err := s.Store.RepositoryFileEntryByID(ctx, job.OrgID, ingestion.FileEntryID)
	if err != nil {
		return fmt.Errorf("load ingestion file entry: %w", err)
	}
	parsed, parseErr := deps.Parse(entry.Path, blob.Content)
	if !parsed.Supported {
		if err := clearRows(); err != nil {
			return err
		}
		return result("unsupported", "", dependencyParseDetail(parsed, 0))
	}
	if parseErr != nil {
		if err := clearRows(); err != nil {
			return err
		}
		return result("error", parseErr.Error(), dependencyParseDetail(parsed, 0))
	}
	inputs := dependencyOccurrenceInputs(parsed.Dependencies)
	if err := s.Store.ReplaceDependencyOccurrences(ctx, ingestion, inputs); err != nil {
		_ = result("error", err.Error(), dependencyParseDetail(parsed, 0))
		return err
	}
	if err := result("parsed", "", dependencyParseDetail(parsed, len(inputs))); err != nil {
		return err
	}
	if s.Artifacts != nil && job.ProjectID != nil && *job.ProjectID != uuid.Nil {
		projectID := *job.ProjectID
		pol, polErr := s.Store.GitHubAutomationPolicy(ctx, job.OrgID, projectID)
		if polErr == nil && (pol.AutoPREnabled || pol.AutoIssueEnabled) {
			incomplete, incErr := s.Store.SnapshotMaterializationIncompleteCount(ctx, job.OrgID, ingestion.SnapshotID)
			pending, pendErr := s.Store.SnapshotPendingParseCount(ctx, job.OrgID, ingestion.SnapshotID)
			if incErr == nil && pendErr == nil && incomplete == 0 && pending == 0 {
				if active, actErr := s.Store.HasActiveProjectJob(ctx, job.OrgID, projectID, quickScanJobType); actErr == nil && !active {
					qsPayload, _ := json.Marshal(map[string]string{"project_id": projectID.String()})
					_, _ = s.Store.EnqueueJob(ctx, job.OrgID, &projectID, quickScanJobType, qsPayload, 60)
				}
			}
		}
	}
	return nil
}

func dependencyOccurrenceInputs(parsed []deps.ParsedDependency) []store.DependencyOccurrenceInput {
	inputs := make([]store.DependencyOccurrenceInput, 0, len(parsed))
	for _, dep := range parsed {
		inputs = append(inputs, store.DependencyOccurrenceInput{
			Ecosystem: dep.Ecosystem, Namespace: dep.Namespace, Name: dep.Name, Version: dep.Version,
			PURL: dep.PURL, Relationship: dep.Relationship, Scope: dep.Scope, Requirement: dep.Requirement,
			ResolvedVersion: dep.ResolvedVersion, Integrity: dep.Integrity, Locator: dep.Locator,
			ParentLocator: dep.ParentLocator, Depth: dep.Depth, Parser: deps.ParserVersion, Evidence: dep.Evidence,
		})
	}
	return inputs
}

func dependencyParseDetail(parsed deps.Result, stored int) string {
	detail := fmt.Sprintf("%s normalized %d dependencies", parsed.Parser, stored)
	if len(parsed.Warnings) > 0 {
		detail += "; warnings: " + strings.Join(parsed.Warnings, "; ")
	}
	if len(detail) > 1800 {
		end := 1800
		for end > 0 && !utf8.ValidString(detail[:end]) {
			end--
		}
		detail = detail[:end]
	}
	return detail
}
