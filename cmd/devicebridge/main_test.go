package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestPrivateRuntimeCLIRejectsDuplicateAndSecretArgumentsWithoutEcho(t *testing.T) {
	for _, args := range [][]string{
		{"serve", "--config", "first", "--config", "second"},
		{"serve", "--token", "SECRET-NEVER-ECHO"},
		{"init", "--config="},
		{"serve", "--config", "first", "extra"},
		{"import-file", "--directory", "first", "--name", "../escape", "--source", "SECRET-NEVER-ECHO"},
	} {
		var out bytes.Buffer
		err := run(context.Background(), args, &out)
		if err == nil || strings.Contains(err.Error()+out.String(), "SECRET-NEVER-ECHO") || strings.Contains(err.Error(), "first") {
			t.Fatal("unsafe CLI argument accepted or echoed")
		}
	}
}
