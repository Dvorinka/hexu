// Package migrations embeds the goose migration set.
package migrations

import "embed"

// FS contains the versioned PostgreSQL migrations.
//
//go:embed *.sql
var FS embed.FS
