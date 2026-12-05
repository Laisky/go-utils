package json

import (
	stdjson "encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestJSONDecodeErrorContext keeps the standard type error available through errors.As.
func TestJSONDecodeErrorContext(t *testing.T) {
	var value int
	for _, tc := range []struct {
		name   string
		decode func() error
	}{
		{"unmarshal json", func() error { return Unmarshal([]byte(`"not an integer"`), &value) }},
		{"unmarshal json string", func() error { return UnmarshalFromString(`"not an integer"`, &value) }},
		{"unmarshal standardized json", func() error { return UnmarshalCommentFromString(`"not an integer"`, &value) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.decode()
			var cause *stdjson.UnmarshalTypeError
			require.ErrorAs(t, err, &cause)
			require.ErrorContains(t, err, tc.name+":")
		})
	}
}

// TestUnmarshalCommentFromString verifies that UnmarshalComment decodes JSON containing line
// comments and strips those comments from its input slice, that UnmarshalCommentFromString
// decodes commented JSON without mutating the caller's string, and that plain Unmarshal rejects
// commented JSON.
func TestUnmarshalCommentFromString(t *testing.T) {
	t.Parallel()

	t.Run("success", func(t *testing.T) {
		raw := []byte(`// comment
		{
			// comment
			"key": "value" // comment
		}`)
		m := map[string]interface{}{}

		require.Contains(t, string(raw), "// comment")
		err := UnmarshalComment(raw, &m)
		require.NoError(t, err)
		require.Equal(t, map[string]interface{}{
			"key": "value",
		}, m)

		// UnmarshalComment will remove all comments in raw
		require.NotContains(t, string(raw), "// comment")
	})

	t.Run("from string does not mutate input", func(t *testing.T) {
		raw := `// comment
		{
			"key": "value" // comment
		}`
		originalRaw := raw
		m := map[string]interface{}{}

		err := UnmarshalCommentFromString(raw, &m)
		require.NoError(t, err)
		require.Equal(t, map[string]interface{}{
			"key": "value",
		}, m)

		// The original string must not be mutated
		require.Equal(t, originalRaw, raw,
			"UnmarshalCommentFromString must not mutate the input string")
	})

	t.Run("not support comment", func(t *testing.T) {
		raw := []byte(`// comment
		{
			// comment
			"key": "value" // comment
		}`)
		m := map[string]interface{}{}

		err := Unmarshal(raw, &m)
		require.ErrorContains(t, err, "invalid character '/' looking for beginning of value")
		require.Empty(t, m)
	})
}
