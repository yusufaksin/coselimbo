package harness

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/yusufaksin/coselimbo/internal/cose"
	fx "github.com/fxamacker/cbor/v2"
)

// GoFxamackerAdapter wraps github.com/fxamacker/cbor/v2 in either default
// mode or CTAP2/FIDO2 strict mode.
type GoFxamackerAdapter struct {
	name    string
	library string
	decMode fx.DecMode
}

// NewGoFxamackerDefaultAdapter creates an adapter using fxamacker/cbor v2 defaults.
func NewGoFxamackerDefaultAdapter() (*GoFxamackerAdapter, error) {
	dm, err := fx.DecOptions{}.DecMode()
	if err != nil {
		return nil, err
	}
	return &GoFxamackerAdapter{
		name:    "go-fxamacker-default",
		library: "github.com/fxamacker/cbor/v2 (default)",
		decMode: dm,
	}, nil
}

// NewGoFxamackerCTAP2Adapter creates an adapter configured for strict CTAP2/FIDO2
// CBOR rules: duplicate map keys rejected, indefinite-length forbidden, CBOR tags
// forbidden, and NaN decoding forbidden.
func NewGoFxamackerCTAP2Adapter() (*GoFxamackerAdapter, error) {
	dm, err := fx.DecOptions{
		DupMapKey:       fx.DupMapKeyEnforcedAPF,
		IndefLength:     fx.IndefLengthForbidden,
		TagsMd:          fx.TagsForbidden,
		NaN:             fx.NaNDecodeForbidden,
		MaxNestedLevels: 32,
	}.DecMode()
	if err != nil {
		return nil, err
	}
	return &GoFxamackerAdapter{
		name:    "go-fxamacker-ctap2",
		library: "github.com/fxamacker/cbor/v2 (CTAP2 strict)",
		decMode: dm,
	}, nil
}

func (a *GoFxamackerAdapter) Name() string          { return a.name }
func (a *GoFxamackerAdapter) Language() string      { return "Go" }
func (a *GoFxamackerAdapter) Library() string       { return a.library }
func (a *GoFxamackerAdapter) SupportedKind() string { return cose.KindCBOR }

func (a *GoFxamackerAdapter) RunBatch(_ context.Context, reqs []Request) ([]Response, error) {
	out := make([]Response, 0, len(reqs))
	for _, req := range reqs {
		out = append(out, a.evalOne(req))
	}
	return out, nil
}

func (a *GoFxamackerAdapter) evalOne(req Request) (resp Response) {
	defer func() {
		if r := recover(); r != nil {
			resp = Response{
				ID:     req.ID,
				Status: StatusError,
				Error:  fmt.Sprintf("panic: %v", r),
			}
		}
	}()

	raw, err := hex.DecodeString(req.InputHex)
	if err != nil {
		return Response{ID: req.ID, Status: StatusError, Error: fmt.Sprintf("invalid input_hex: %v", err)}
	}

	var decoded any
	if err := a.decMode.Unmarshal(raw, &decoded); err != nil {
		return Response{ID: req.ID, Status: StatusReject, Error: err.Error()}
	}

	return Response{
		ID:        req.ID,
		Status:    StatusAccept,
		ParsedAlg: summarizeCBORMap(decoded),
	}
}

// summarizeCBORMap extracts a deterministic signature of security-relevant
// COSE header / COSE_Key map entries (int and text keys 1, "1", 3, "3", -1, "-1")
// so the oracle detects first-key-wins vs last-key-wins and JS key-coercion bugs.
func summarizeCBORMap(v any) string {
	// Unwrap CBOR tags if present so tagged maps are also summarized.
	for {
		tag, ok := v.(fx.Tag)
		if !ok {
			break
		}
		v = tag.Content
	}

	switch m := v.(type) {
	case map[any]any:
		return summarizeAnyMap(m)
	case map[string]any:
		return summarizeStringMap(m)
	default:
		return ""
	}
}

func summarizeAnyMap(m map[any]any) string {
	type probe struct {
		label string
		intK  *int64
		strK  *string
	}
	i1, i3, im1 := int64(1), int64(3), int64(-1)
	s1, s3, sm1 := "1", "3", "-1"
	probes := []probe{
		{label: "i1", intK: &i1},
		{label: "s1", strK: &s1},
		{label: "i3", intK: &i3},
		{label: "s3", strK: &s3},
		{label: "i-1", intK: &im1},
		{label: "s-1", strK: &sm1},
	}

	var parts []string
	for _, p := range probes {
		if p.intK != nil {
			if val, found := lookupIntKey(m, *p.intK); found {
				parts = append(parts, fmt.Sprintf("%s=%s", p.label, formatGoValue(val)))
			}
		} else if p.strK != nil {
			if val, found := m[*p.strK]; found {
				parts = append(parts, fmt.Sprintf("%s=%s", p.label, formatGoValue(val)))
			}
		}
	}
	return strings.Join(parts, ",")
}

func summarizeStringMap(m map[string]any) string {
	probes := []struct {
		label string
		key   string
	}{
		{"s1", "1"},
		{"s3", "3"},
		{"s-1", "-1"},
	}
	var parts []string
	for _, p := range probes {
		if val, found := m[p.key]; found {
			parts = append(parts, fmt.Sprintf("%s=%s", p.label, formatGoValue(val)))
		}
	}
	return strings.Join(parts, ",")
}

func lookupIntKey(m map[any]any, target int64) (any, bool) {
	if target >= 0 {
		if v, ok := m[uint64(target)]; ok {
			return v, true
		}
	}
	if v, ok := m[target]; ok {
		return v, true
	}
	if v, ok := m[int(target)]; ok {
		return v, true
	}
	return nil, false
}

func formatGoValue(v any) string {
	switch x := v.(type) {
	case int64:
		return fmt.Sprintf("%d", x)
	case uint64:
		return fmt.Sprintf("%d", x)
	case int:
		return fmt.Sprintf("%d", x)
	case string:
		return fmt.Sprintf("%q", x)
	case []byte:
		return "h'" + hex.EncodeToString(x) + "'"
	case bool:
		if x {
			return "true"
		}
		return "false"
	case []any:
		elems := make([]string, len(x))
		for i, elem := range x {
			elems[i] = formatGoValue(elem)
		}
		return "[" + strings.Join(elems, ",") + "]"
	default:
		return fmt.Sprintf("%v", v)
	}
}
