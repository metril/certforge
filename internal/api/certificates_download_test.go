package api

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/metril/certforge/internal/api/gen"
)

// The generated wrapper lets ?parts= through, so the handler must reject it.
func TestDownloadCertificateVersionEmptyParts(t *testing.T) {
	_, err := (&Server{}).DownloadCertificateVersion(context.Background(), gen.DownloadCertificateVersionRequestObject{})
	var he *HTTPError
	if !errors.As(err, &he) || he.Status != http.StatusBadRequest {
		t.Fatalf("err = %v, want a 400 HTTPError", err)
	}
}
