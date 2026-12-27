// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

package main

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
)

// runner runs one fixed command. Tests swap in a fake.
type runner interface {
	Run(ctx context.Context, name string, args ...string) (string, error)
}

const maxOutput = 32 << 10

// commands is the whole set of programs this server ever executes, by
// absolute path. Nothing else can be run, whatever a caller asks for.
var commands = map[string][]string{
	"systemctl":  {"/usr/bin/systemctl", "/bin/systemctl"},
	"journalctl": {"/usr/bin/journalctl", "/bin/journalctl"},
	"ip":         {"/usr/sbin/ip", "/usr/bin/ip", "/sbin/ip", "/bin/ip"},
	"tailscale":  {"/usr/bin/tailscale", "/usr/local/bin/tailscale", "/usr/sbin/tailscale"},
}

type systemRunner struct{}

func (systemRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	path, err := resolve(name)
	if err != nil {
		return "", err
	}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{
		"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
		"LANG=C.UTF-8",
		"SYSTEMD_PAGER=",
		"SYSTEMD_COLORS=0",
	}
	var out capped
	cmd.Stdout = &out
	cmd.Stderr = &out
	err = cmd.Run()
	text := out.String()
	if out.truncated {
		text += "\n[output truncated]"
	}
	if err != nil {
		return text, fmt.Errorf("%s: %w", name, err)
	}
	return text, nil
}

func resolve(name string) (string, error) {
	for _, p := range commands[name] {
		if _, err := exec.LookPath(p); err == nil {
			return p, nil
		}
	}
	return "", fmt.Errorf("%s is not installed in any of %s", name, strings.Join(commands[name], ", "))
}

// capped keeps the first maxOutput bytes and drops the rest.
type capped struct {
	buf       bytes.Buffer
	truncated bool
}

func (c *capped) Write(p []byte) (int, error) {
	room := maxOutput - c.buf.Len()
	if room <= 0 {
		c.truncated = true
		return len(p), nil
	}
	if len(p) > room {
		c.buf.Write(p[:room])
		c.truncated = true
		return len(p), nil
	}
	return c.buf.Write(p)
}

func (c *capped) String() string { return c.buf.String() }
