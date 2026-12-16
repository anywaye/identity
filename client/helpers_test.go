package client

import (
	"context"
	"errors"
	"time"

	uuidlib "github.com/google/uuid"

	openapiTypes "github.com/oapi-codegen/runtime/types"
)

func contextWithTimeout(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), d)
}

func errorsAs(err error, target any) bool { return errors.As(err, target) }

func uuidOf(s string) openapiTypes.UUID {
	parsed, err := uuidlib.Parse(s)
	if err != nil {
		panic("fixture uuid " + s + ": " + err.Error())
	}
	return parsed
}

func ptr[T any](value T) *T { return &value }

// sortStrings is a tiny insertion sort shared by the behaviour tests and the
// CI-only document-drift checks. It lives in an untagged helper file so
// compiling either tier on its own still resolves it.
func sortStrings(values []string) {
	for i := 1; i < len(values); i++ {
		for j := i; j > 0 && values[j] < values[j-1]; j-- {
			values[j], values[j-1] = values[j-1], values[j]
		}
	}
}
