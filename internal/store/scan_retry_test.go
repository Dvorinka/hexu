package store

import (
	"testing"
	"time"

	"github.com/dvorinka/hexu/internal/scancontract"
)

func TestRetryableScanResultRequiresAllErrorsRetryable(t *testing.T) {
	result := scancontract.ResultEnvelope{
		Status: scancontract.ResultFailed,
		Errors: []scancontract.ScanError{{Code: "network", Retryable: true}},
	}
	if !retryableScanResult(result) {
		t.Fatal("retryable failed scan was not selected for retry")
	}
	result.Errors = append(result.Errors, scancontract.ScanError{Code: "invalid", Retryable: false})
	if retryableScanResult(result) {
		t.Fatal("mixed retryability must fail closed")
	}
	result.Status = scancontract.ResultCancelled
	result.Errors = result.Errors[:1]
	if retryableScanResult(result) {
		t.Fatal("cancelled scan must not retry")
	}
}

func TestScanRetryDelayIsExponentialAndBounded(t *testing.T) {
	if scanRetryDelay(1) != 30*time.Second || scanRetryDelay(2) != time.Minute || scanRetryDelay(3) != 2*time.Minute {
		t.Fatal("initial retry backoff incorrect")
	}
	if scanRetryDelay(10) != 5*time.Minute {
		t.Fatal("retry backoff is not capped")
	}
}
