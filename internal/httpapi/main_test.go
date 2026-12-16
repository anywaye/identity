package httpapi

import (
	"io"
	"log/slog"
	"os"
	"testing"

	"github.com/anywaye/identity/internal/platform/dbtest"
)

func TestMain(m *testing.M) {
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	os.Exit(dbtest.Main(m))
}
