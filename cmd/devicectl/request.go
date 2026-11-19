package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/surya-gorla/devicebridge/internal/opauth"
	"github.com/surya-gorla/devicebridge/internal/ownerclient"
)

type requestOptions struct {
	config, tokenEnvironment, requestFile, receiptFile string
	workspace, publicKey, operation, path              string
	vault, localID, root, acknowledge                  string
	grantFile, resultFile                              string
	ttl                                                time.Duration
}

func requestCommand(command string) bool {
	return command == "prepare" || command == "approve-request" || command == "submit-request" || command == "status-request"
}

func parseRequestOptions(command string, args []string) (requestOptions, error) {
	var o requestOptions
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&o.config, "config", "", "existing private trusted runtime configuration")
	fs.StringVar(&o.requestFile, "request-file", "", "protected retained operation request")
	if command != "approve-request" {
		fs.StringVar(&o.tokenEnvironment, "token-env", "", "existing DEVICEBRIDGE_* access token environment name")
	}
	switch command {
	case "prepare":
		fs.StringVar(&o.receiptFile, "receipt-file", "", "existing protected enrollment receipt")
		fs.StringVar(&o.workspace, "workspace", "", "exact configured guarded workspace")
		fs.StringVar(&o.publicKey, "owner-public-key", "", "recorded owner signing public key pin")
		fs.StringVar(&o.operation, "operation", "", "read or list")
		fs.StringVar(&o.path, "path", "", "exact workspace-relative path")
	case "approve-request":
		fs.StringVar(&o.vault, "vault", "", "existing protected owner signing vault")
		fs.StringVar(&o.localID, "local-id", "", "existing local owner key profile")
		fs.StringVar(&o.root, "root", "", "existing guarded disposable workspace")
		fs.DurationVar(&o.ttl, "ttl", 30*time.Second, "whole seconds from 1s to 60s")
		fs.StringVar(&o.acknowledge, "acknowledge", "", "existing explicit one-operation acknowledgement")
	case "submit-request":
		fs.StringVar(&o.grantFile, "grant-file", "", "existing protected one-use grant")
		fs.StringVar(&o.resultFile, "result-file", "", "new protected result file")
	}
	seen := map[string]bool{}
	for i := 0; i < len(args); i++ {
		name := strings.TrimPrefix(strings.TrimPrefix(args[i], "-"), "-")
		if name == args[i] || name == "" {
			return o, errArguments
		}
		name, _, inline := strings.Cut(name, "=")
		if fs.Lookup(name) == nil || seen[name] {
			return o, errArguments
		}
		seen[name] = true
		if !inline {
			i++
			if i >= len(args) {
				return o, errArguments
			}
		}
	}
	if fs.Parse(args) != nil || fs.NArg() != 0 || !absoluteOperatorPath(o.config) || !absoluteOperatorPath(o.requestFile) {
		return o, errArguments
	}
	if command != "approve-request" && !tokenEnvironmentPattern.MatchString(o.tokenEnvironment) {
		return o, errArguments
	}
	switch command {
	case "prepare":
		if _, ok := networkPin(o.publicKey); !ok || !absoluteOperatorPath(o.receiptFile) || o.requestFile == o.receiptFile ||
			!validApprovalPath(o.operation, o.path) || !(opauth.Identity{Tenant: "check", Owner: "check", Device: "check", Workspace: o.workspace}).Valid() {
			return o, errArguments
		}
	case "approve-request":
		if !absoluteOperatorPath(o.vault) || len(o.vault) > 240 || !absoluteOperatorPath(o.root) ||
			!(opauth.Identity{Tenant: "check", Owner: "check", Device: o.localID, Workspace: "check"}).Valid() ||
			o.ttl < time.Second || o.ttl > opauth.MaxGrantAge || o.ttl%time.Second != 0 ||
			(o.acknowledge != "" && o.acknowledge != acknowledgement) {
			return o, errArguments
		}
	case "submit-request":
		if !absoluteOperatorPath(o.grantFile) || !absoluteOperatorPath(o.resultFile) ||
			o.resultFile == o.grantFile || o.requestFile == o.resultFile || o.requestFile == o.grantFile {
			return o, errArguments
		}
	}
	return o, nil
}

func (a *application) runRequest(command string, args []string) error {
	o, err := parseRequestOptions(command, args)
	if err != nil {
		return err
	}
	deps := a.network
	if deps == nil || deps.load == nil || deps.read == nil {
		return ownerclient.ErrConfig
	}
	output := o.resultFile
	if command == "prepare" {
		output = o.requestFile
	}
	if output != "" && (deps.checkOutput == nil || deps.write == nil || deps.checkOutput(output) != nil) {
		return ownerclient.ErrProtectedFile
	}
	resource, roots, err := deps.load(o.config)
	if err != nil {
		return ownerclient.ErrConfig
	}
	var request ownerclient.OperationRequest
	if command != "prepare" {
		data, err := deps.read(o.requestFile, ownerclient.MaxOperationRequestBytes)
		if err != nil {
			return ownerclient.ErrProtectedFile
		}
		request, err = ownerclient.ParseOperationRequest(data)
		clear(data)
		if err != nil || request.ResourceID != resource {
			return ownerclient.ErrInput
		}
	}
	if command == "approve-request" {
		// The existing signer/fixture/review enforce their original boundaries.
		// No token or network client is used. The grant does not sign this ID.
		if _, err := fmt.Fprintf(a.review, "Retained request: %s\nConfigured service: %q\n"+
			"The request file is not authority. The one-use grant binds scope, not the recovery ID.\n", request.OperationID, resource); err != nil {
			return errConsent
		}
		approvalArgs := []string{"approve", "--vault", o.vault, "--tenant", request.Tenant, "--owner", request.Owner,
			"--local-id", o.localID, "--public-key", request.OwnerPublicKey, "--device", request.Device,
			"--workspace", request.Workspace, "--root", o.root, "--operation", request.Operation, "--path", request.Path,
			"--ttl", o.ttl.String()}
		if o.acknowledge != "" {
			approvalArgs = append(approvalArgs, "--acknowledge", o.acknowledge)
		}
		return a.run(approvalArgs)
	}
	if deps.lookupEnv == nil || deps.newClient == nil {
		return ownerclient.ErrConfig
	}
	token, ok := deps.lookupEnv(o.tokenEnvironment)
	if !ok || token == "" {
		return errors.New("access token unavailable in the named DEVICEBRIDGE environment variable")
	}
	client, err := deps.newClient(ownerclient.Config{ResourceID: resource, Roots: roots})
	if err != nil || client == nil {
		return ownerclient.ErrConfig
	}
	defer client.Close()
	ctx := context.Background()
	if command == "prepare" {
		return a.prepareRequest(ctx, client, token, resource, o)
	}
	account, err := client.Account(ctx, token)
	if err != nil {
		return err
	}
	if account != (ownerclient.Account{Tenant: request.Tenant, Owner: request.Owner}) {
		return ownerclient.ErrDenied
	}
	if command == "status-request" {
		status, err := client.Status(ctx, token, request.Device, request.OperationID)
		if err != nil {
			return err
		}
		return a.emit(status)
	}
	return a.submitExisting(ctx, client, token, networkOptions{tenant: request.Tenant, owner: request.Owner,
		device: request.Device, workspace: request.Workspace, publicKey: request.OwnerPublicKey,
		operation: request.Operation, path: request.Path, operationID: request.OperationID,
		grantFile: o.grantFile, resultFile: o.resultFile})
}

func (a *application) prepareRequest(ctx context.Context, client ownerService, token, resource string, o requestOptions) error {
	data, err := a.network.read(o.receiptFile, 8<<10)
	if err != nil {
		return ownerclient.ErrProtectedFile
	}
	receipt, err := ownerclient.ParseDeviceReceipt(data)
	clear(data)
	if err != nil {
		return err
	}
	devicePublic, _ := hex.DecodeString(receipt.PublicKey)
	account := ownerclient.Account{Tenant: receipt.Tenant, Owner: receipt.Owner}
	current, err := client.Reconcile(ctx, token, account, ed25519.PublicKey(devicePublic))
	if err != nil {
		return err
	}
	if current != receipt {
		return ownerclient.ErrDenied
	}
	ownerPublic, _ := networkPin(o.publicKey)
	request, err := ownerclient.NewOperationRequest(resource, opauth.Identity{Tenant: receipt.Tenant, Owner: receipt.Owner,
		Device: receipt.DeviceID, Workspace: o.workspace}, ownerPublic, o.operation, o.path)
	if err != nil {
		return err
	}
	encoded, err := request.Encode()
	if err != nil {
		return err
	}
	defer clear(encoded)
	if a.network.write(o.requestFile, encoded) != nil {
		return errors.New("request was not saved; inspect partial protected output; no operation was approved or dispatched")
	}
	return a.emit(struct {
		OperationID  string `json:"operation_id"`
		RequestSaved bool   `json:"request_saved"`
		Approved     bool   `json:"approved"`
		Dispatched   bool   `json:"dispatched"`
	}{request.OperationID, true, false, false})
}

const requestUsage = `
Retained request workflow (same private runtime and protected Windows files):
  prepare         --config FILE --token-env DEVICEBRIDGE_ACCESS_TOKEN
                  --receipt-file EXISTING_ENROLLMENT_RECEIPT --workspace ID
                  --owner-public-key HEX --operation read|list --path RELATIVE
                  --request-file NEW_PRIVATE_FILE
  approve-request --config FILE --request-file EXISTING_PRIVATE_REQUEST
                  --vault DIR --local-id ID --root GUARDED_WORKSPACE [--ttl 30s]
                  [--acknowledge approve-this-exact-one-use-operation]
  submit-request  --config FILE --token-env DEVICEBRIDGE_ACCESS_TOKEN
                  --request-file EXISTING_PRIVATE_REQUEST --grant-file EXISTING_PRIVATE_GRANT
                  --result-file NEW_PRIVATE_FILE
  status-request  --config FILE --token-env DEVICEBRIDGE_ACCESS_TOKEN
                  --request-file EXISTING_PRIVATE_REQUEST

prepare reconciles the existing enrolled device and exclusively saves the exact request and
random recovery ID before any approval. It never creates keys, enrollment or permissions.
approve-request retains the existing explicit local review and maximum 60-second one-use grant.
submit-request reads an existing grant; it never signs, retries or replaces the retained ID.
status-request returns metadata only. Keep the original request after an uncertain result.
These network forms require the existing owner-management account scope; submission also
requires files:read. The request contains intent, not authority or a signed operation ID.
Do not edit it for recovery. A different scope requires a new explicit request and approval.
`
