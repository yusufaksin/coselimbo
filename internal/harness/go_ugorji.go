package harness

import (
	"context"
	"encoding/hex"
	"fmt"

	"github.com/DelaxSS/coselimbo/internal/cose"
	"github.com/ugorji/go/codec"
)

// GoUgorjiCBORAdapter wraps github.com/ugorji/go/codec using its default CborHandle.
type GoUgorjiCBORAdapter struct{}

func NewGoUgorjiCBORAdapter() *GoUgorjiCBORAdapter { return &GoUgorjiCBORAdapter{} }

func (a *GoUgorjiCBORAdapter) Name() string          { return "go-ugorji-cbor" }
func (a *GoUgorjiCBORAdapter) Language() string      { return "Go" }
func (a *GoUgorjiCBORAdapter) Library() string       { return "github.com/ugorji/go/codec (CborHandle)" }
func (a *GoUgorjiCBORAdapter) SupportedKind() string { return cose.KindCBOR }

func (a *GoUgorjiCBORAdapter) RunBatch(_ context.Context, reqs []Request) ([]Response, error) {
	out := make([]Response, 0, len(reqs))
	for _, req := range reqs {
		out = append(out, a.evalOne(req))
	}
	return out, nil
}

func (a *GoUgorjiCBORAdapter) evalOne(req Request) (resp Response) {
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

	var h codec.CborHandle
	var decoded any
	dec := codec.NewDecoderBytes(raw, &h)
	if err := dec.Decode(&decoded); err != nil {
		return Response{ID: req.ID, Status: StatusReject, Error: err.Error()}
	}

	return Response{
		ID:        req.ID,
		Status:    StatusAccept,
		ParsedAlg: summarizeCBORMap(decoded),
	}
}
