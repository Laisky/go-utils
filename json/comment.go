package json

import (
	"encoding/json"

	"github.com/Laisky/go-utils/v7/common"

	// json2 "github.com/go-json-experiment/json"
	"github.com/Laisky/errors/v2"
	"github.com/tailscale/hujson"
)

var (
	// Unmarshal decodes standard JSON and retains decoder errors through its error chain.
	Unmarshal = func(data []byte, v any) error {
		return errors.Wrap(json.Unmarshal(data, v), "unmarshal json")
	}
)

// UnmarshalFromString unmarshal json from string, do not support comment
func UnmarshalFromString(str string, v interface{}) (err error) {
	return errors.Wrap(Unmarshal(common.Str2Bytes(str), v), "unmarshal json string")
}

// UnmarshalComment unmarshal json, support comment
//
// Notice: this func will change the content of raw, all comments will be removed
func UnmarshalComment(raw []byte, v interface{}) (err error) {
	if len(raw) == 0 {
		return nil
	}

	data, err := standardizeJSON(raw)
	if err != nil {
		return errors.Wrap(err, "standardize json")
	}

	return errors.Wrap(Unmarshal(data, v), "unmarshal standardized json")
}

// UnmarshalCommentFromString unmarshal json from string, support comment
func UnmarshalCommentFromString(str string, v interface{}) (err error) {
	// Use a safe copy instead of common.Str2Bytes, because UnmarshalComment
	// mutates its input (via hujson.Parse), which would corrupt the
	// immutable string memory when using unsafe zero-copy conversion.
	return errors.Wrap(UnmarshalComment([]byte(str), v), "unmarshal commented json string")
}

// standardizeJSON parses b as HuJSON (JSON that may contain comments and trailing commas) and
// returns the equivalent standard JSON with all comments removed. The conversion reuses the
// memory of b, so its content is modified. If b cannot be parsed, it returns b unchanged together
// with a wrapped parse error.
func standardizeJSON(b []byte) ([]byte, error) {
	ast, err := hujson.Parse(b)
	if err != nil {
		return b, errors.Wrap(err, "parse json by hujson")
	}

	ast.Standardize()
	return ast.Pack(), nil
}
