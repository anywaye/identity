package courier

import (
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
)

// TestTheWireRequestFieldsAreInCouriersClosedSchema holds identity's outbound
// MessageRequest against the pinned courier document's SendMessageRequest.
// courier refuses an unknown body field with 422 unknown_field, so any field
// added here has to be declared there in the same change — the production
// social_link failure was `provider` sent by identity and absent from courier's
// closed schema.
func TestTheWireRequestFieldsAreInCouriersClosedSchema(t *testing.T) {
	document := findCourierOpenAPI(t)
	raw, err := os.ReadFile(document)
	if err != nil {
		t.Fatalf("reading courier's document: %v", err)
	}
	properties, closed, err := extractSendMessageRequestSchema(raw)
	if err != nil {
		t.Fatalf("parsing SendMessageRequest out of %s: %v", document, err)
	}
	if !closed {
		t.Errorf("courier's SendMessageRequest in %s does not declare "+
			"additionalProperties: false; identity's closed-vocabulary "+
			"assumption and this check no longer hold", document)
	}

	typ := reflect.TypeOf(MessageRequest{})
	checked := 0
	for i := 0; i < typ.NumField(); i++ {
		field := typ.Field(i)
		name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
		if name == "-" {
			continue // a client-side field, never on the wire
		}
		if name == "" {
			t.Errorf("MessageRequest.%s has no json field name, so this check "+
				"cannot see what it sends", field.Name)
			continue
		}
		checked++
		if _, declared := properties[name]; !declared {
			t.Errorf("MessageRequest.%s sends %q, which courier's "+
				"SendMessageRequest in %s does not declare; courier will "+
				"answer 422 unknown_field", field.Name, name, document)
		}
	}
	if checked == 0 {
		t.Fatal("MessageRequest has no json-tagged fields; this check agreed with nothing")
	}
	t.Logf("all %d JSON fields of MessageRequest are declared by SendMessageRequest in %s",
		checked, document)
}

// extractSendMessageRequestSchema reads SendMessageRequest's declared properties
// and additionalProperties from courier's document, over the same YAML subset as
// extractNotificationTypes. A missing schema, an empty properties block or an
// unreadable property line is an error rather than an empty set: a reader that
// finds nothing agrees with another reader that finds nothing.
func extractSendMessageRequestSchema(raw []byte) (map[string]struct{}, bool, error) {
	lines := strings.Split(string(raw), "\n")
	start := -1
	for i, line := range lines {
		if strings.TrimSpace(line) == "SendMessageRequest:" {
			start = i
			break
		}
	}
	if start < 0 {
		return nil, false, errors.New("courier's document has no SendMessageRequest schema")
	}

	schemaIndent := len(lineIndent(lines[start]))
	properties := make(map[string]struct{})
	inProperties := false
	propertiesIndent := 0
	propertyIndent := -1
	closed := false

	for _, line := range lines[start+1:] {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(lineIndent(line))
		if indent <= schemaIndent {
			break
		}
		if trimmed == "additionalProperties: false" {
			closed = true
			continue
		}
		if trimmed == "properties:" {
			inProperties = true
			propertiesIndent = indent
			continue
		}
		if !inProperties {
			continue
		}
		if indent <= propertiesIndent {
			inProperties = false
			continue
		}
		if propertyIndent >= 0 && indent != propertyIndent {
			continue // a property's description or nested schema
		}
		key, ok := schemaPropertyKey(trimmed)
		if !ok {
			return nil, false, errors.New("cannot parse SendMessageRequest property line: " + trimmed)
		}
		propertyIndent = indent
		properties[key] = struct{}{}
	}
	if len(properties) == 0 {
		return nil, false, errors.New("SendMessageRequest declares no properties")
	}
	return properties, closed, nil
}

func lineIndent(line string) string {
	return line[:len(line)-len(strings.TrimLeft(line, " "))]
}

func schemaPropertyKey(line string) (string, bool) {
	key, _, found := strings.Cut(line, ":")
	if !found || key == "" {
		return "", false
	}
	for _, r := range key {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '_' || r == '-') {
			return "", false
		}
	}
	return key, true
}

func TestTheSendMessageRequestReaderRefusesToUnderRead(t *testing.T) {
	const valid = `  schemas:
    SendMessageRequest:
      type: object
      required: [type, user_id, to]
      additionalProperties: false
      properties:
        type:
          $ref: '#/components/schemas/NotificationType'
        provider:
          type: string
          description: |
            The social provider, named in both bodies.
`
	cases := []struct {
		name       string
		document   string
		wantFields int
		wantClosed bool
		wantErr    bool
	}{
		{"a closed schema with two properties", valid, 2, true, false},
		{"no SendMessageRequest schema", "  schemas: {}\n", 0, false, true},
		{"no properties block", "  schemas:\n    SendMessageRequest:\n      type: object\n      additionalProperties: false\n", 0, false, true},
		{"empty properties block", "  schemas:\n    SendMessageRequest:\n      properties:\n", 0, false, true},
		{"additionalProperties true", strings.Replace(valid, "additionalProperties: false", "additionalProperties: true", 1), 2, false, false},
		{"no additionalProperties declaration", strings.Replace(valid, "      additionalProperties: false\n", "", 1), 2, false, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			properties, closed, err := extractSendMessageRequestSchema([]byte(tc.document))
			if tc.wantErr {
				if err == nil {
					t.Fatalf("reader returned %v, %t, nil; want an error", properties, closed)
				}
				return
			}
			if err != nil {
				t.Fatalf("reader: %v", err)
			}
			if len(properties) != tc.wantFields {
				t.Errorf("read %d properties (%v), want %d", len(properties), properties, tc.wantFields)
			}
			if closed != tc.wantClosed {
				t.Errorf("closed = %t, want %t", closed, tc.wantClosed)
			}
		})
	}
}
