package agenttaint

import (
	"context"
	stdjson "encoding/json"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
)

// decode reads JSON into a value. Numbers in an `any` stay as they were written:
// a float64 would change what was checked.
func decode(data jsontext.Value, into any, options ...json.Options) error {
	exact := func(decoder *jsontext.Decoder, value *any) error {
		if decoder.PeekKind() == '0' {
			*value = stdjson.Number("")
		}
		// The default does the rest.
		return errors.ErrUnsupported
	}
	options = append(options, json.WithUnmarshalers(json.UnmarshalFromFunc(exact)))
	return json.Unmarshal(data, into, options...)
}

// carryOut does what was permitted, and registers its error.
func carryOut[R any](g *Gateway, permitted *Permitted, do func() (R, error)) (R, error) {
	result, err := do()
	if err == nil {
		return result, nil
	}
	var none R
	if unrecorded := g.Failure(permitted, err.Error()); unrecorded != nil {
		return none, unrecorded
	}
	return none, err
}

// Forward sends an MCP request through any client, if the gateway allows it.
//
// send gets the params the gateway checked. Its result, or its error, is
// recorded before Forward returns it. Use it for every request whose answer the
// model reads, also to list tools: servers write their descriptions.
//
// P and R are the params and the result of the client library, or
// jsontext.Value.
func Forward[P, R any](
	ctx context.Context, g *Gateway, method string, params P,
	send func(context.Context, P) (R, error),
) (R, error) {
	var none, shown R
	permitted, err := g.Request(method, params)
	if err != nil {
		return none, err
	}
	result, err := carryOut(g, permitted, func() (R, error) {
		var checked P
		if err := decode(permitted.Params, &checked); err != nil {
			return none, err
		}
		return send(ctx, checked)
	})
	if err != nil {
		return none, err
	}
	recorded, err := g.Result(permitted, result)
	if err != nil {
		return none, err
	}
	if err := decode(recorded, &shown); err != nil {
		return none, err
	}
	return shown, nil
}

// GuardTool wraps a function that implements a tool.
//
// It runs only if the gateway allows the call, with the arguments the gateway
// checked: they go through JSON. The caller gets the result once the gateway
// has recorded it.
func GuardTool[A, R any](
	g *Gateway, name string, tool func(context.Context, A) (R, error),
) func(context.Context, A) (R, error) {
	return func(ctx context.Context, arguments A) (R, error) {
		var none R
		permitted, err := g.CallTool(name, arguments)
		if err != nil {
			return none, err
		}
		result, err := carryOut(g, permitted, func() (R, error) {
			var checked A
			if err := permitted.Arguments(&checked); err != nil {
				return none, err
			}
			return tool(ctx, checked)
		})
		if err != nil {
			return none, err
		}
		text, isText := any(result).(string)
		if !isText {
			encoded, err := json.Marshal(result)
			if err != nil {
				return none, err
			}
			text = string(encoded)
		}
		content := []map[string]string{{"type": "text", "text": text}}
		if _, err := g.Result(permitted, map[string]any{"content": content}); err != nil {
			return none, err
		}
		return result, nil
	}
}
