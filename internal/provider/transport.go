package provider

import (
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/dvorinka/hexu/internal/notifications"
)

// providerClients caches one SSRF-guarded HTTP client per (timeout,
// allowPrivate) configuration. Rebuilding a transport per client
// construction discarded its connection pool on every job; sharing it keeps
// the validated dialer and redirect protections identical while letting
// connections reuse.
var providerClients sync.Map // string -> *http.Client

func sharedProviderHTTPClient(timeout time.Duration, allowPrivate bool) *http.Client {
	key := fmt.Sprintf("%s/%t", timeout, allowPrivate)
	if cached, ok := providerClients.Load(key); ok {
		return cached.(*http.Client)
	}
	client := notifications.HTTPClient(timeout, allowPrivate)
	actual, _ := providerClients.LoadOrStore(key, client)
	return actual.(*http.Client)
}
