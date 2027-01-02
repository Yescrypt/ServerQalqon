package collector

import (
	"bytes"
	"encoding/json"
	"errors"

	"github.com/Yescrypt/serverqalqon/internal/model"
)

// The protocol: one connection, one request, one answer, then close.
//
// The request is one JSON object with exactly the fields "v" and "op". It ends
// when the client closes its writing side, not with a newline: this way the
// collector sees everything that was sent and can refuse trailing data.
// The answer is one Response.

// ProtocolVersion is the only value of "v" that both sides accept.
const ProtocolVersion = 1

// The operations. They take no parameters: the collector alone decides what
// it reads, so a broken-in bot cannot point it at a file or a process.
const (
	OpPorts      = "ports"
	OpSSHConfig  = "ssh_config"
	OpContainers = "containers"
	OpServices   = "services"
	OpProjects   = "projects"
	OpLogins     = "logins"
	OpAccess     = "access"
)

// The only error texts that leave the collector. Details stay in its log.
const (
	ErrorBusy       = "busy"
	ErrorBadRequest = "bad request"
	ErrorInternal   = "internal error"
)

// MaxAnswerSize is the largest answer the collector sends and a client reads.
const MaxAnswerSize = 64 << 20

const maxRequestSize = 1 << 10

// Request is what a client sends.
type Request struct {
	V  int    `json:"v"`
	Op string `json:"op"`
}

// Response is what the collector answers. Data and Warnings are absent from
// an error answer. Unchecked is only for the projects.
type Response struct {
	V         int               `json:"v"`
	OK        bool              `json:"ok"`
	Data      any               `json:"data,omitempty"`
	Unchecked []model.Unchecked `json:"unchecked,omitempty"`
	Warnings  []string          `json:"warnings,omitzero"`
	Error     string            `json:"error,omitempty"`
}

var errNotAllowed = errors.New("not exactly the fields v and op, once each")

// parseRequest returns the operation name; the caller checks that it exists.
// It walks over the tokens because json.Unmarshal is too forgiving here: it
// takes "OP" for "op" and silently keeps the last of two equal fields.
func parseRequest(data []byte) (string, error) {
	if len(data) > maxRequestSize {
		return "", errors.New("request too large")
	}
	// Valid also refuses anything but whitespace after the first value.
	if !json.Valid(data) {
		return "", errors.New("request is not one JSON value")
	}
	fields, err := requestFields(data)
	if err != nil {
		return "", err
	}
	op, isText := fields["op"].(string)
	if len(fields) != 2 || !isText {
		return "", errNotAllowed
	}
	if fields["v"] != json.Number("1") {
		return "", errors.New("unsupported protocol version")
	}
	return op, nil
}

// requestFields reads a flat JSON object. data must be valid JSON.
func requestFields(data []byte) (map[string]json.Token, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber() // keeps 1.0 and 1e0 apart from 1
	if start, err := decoder.Token(); err != nil || start != json.Delim('{') {
		return nil, errNotAllowed
	}
	fields := map[string]json.Token{}
	for decoder.More() {
		name, err := decoder.Token()
		if err != nil {
			return nil, errNotAllowed
		}
		value, err := decoder.Token()
		if err != nil {
			return nil, errNotAllowed
		}
		text, isText := name.(string)
		_, isNested := value.(json.Delim)
		_, isTwice := fields[text]
		if !isText || isNested || isTwice {
			return nil, errNotAllowed
		}
		fields[text] = value
	}
	return fields, nil
}
