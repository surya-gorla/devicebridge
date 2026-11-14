package demodevice

import (
	"unicode/utf8"

	"github.com/surya-gorla/devicebridge/internal/agent"
	"github.com/surya-gorla/devicebridge/internal/demorpc"
	"github.com/surya-gorla/devicebridge/internal/opauth"
)

// Execute is the ONE read-only synthetic operation implementation shared by
// the legacy transport test and new enrolled-key WebSocket. The caller must
// open the explicitly marked temporary file fixture with agent.OpenFiles.
//
// This is never an unrestricted local computer operation: every request
// requires a durable, one-use owner-signed grant and os.Root confinement.
func Execute(files *agent.Files, verifier *opauth.Verifier, req demorpc.Message) demorpc.Message {
	resp := demorpc.Message{Type: "result", ID: req.ID}
	if files == nil || verifier == nil || !verifier.HasDurableState() {
		resp.Error = "durable device authorization unavailable"
		return resp
	}
	if req.Type != "request" || len(req.ID) != 32 ||
		len(req.Path) == 0 || len(req.Path) > 512 {
		resp.Error = "invalid synthetic operation envelope"
		return resp
	}
	if err := verifier.VerifyAndConsume(req.Approval, req.Operation, req.Path); err != nil {
		resp.Error = "owner authorization denied"
		return resp
	}
	switch req.Operation {
	case demorpc.OperationList:
		entries, err := files.ListDir(req.Path)
		if err != nil {
			resp.Error = "directory access denied"
		} else {
			resp.Entries = entries
		}
	case demorpc.OperationRead:
		data, err := files.ReadFile(req.Path)
		if err != nil || !utf8.Valid(data) {
			resp.Error = "file access denied"
		} else {
			resp.Content = string(data)
		}
	default:
		resp.Error = "operation not permitted"
	}
	return resp
}
