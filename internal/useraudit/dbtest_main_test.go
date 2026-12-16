package useraudit

import (
	"os"
	"testing"

	"github.com/anywaye/identity/internal/platform/dbtest"
)

// Main drops this package's cloned database when the test binary exits.
func TestMain(m *testing.M) { os.Exit(dbtest.Main(m)) }
