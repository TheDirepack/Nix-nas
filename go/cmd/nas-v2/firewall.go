package main

import (
	"regexp"
	"strconv"
	"strings"
)

var firewallZoneName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]{0,16}$`)
var firewallPort = regexp.MustCompile(`^[0-9]{1,5}(?:-[0-9]{1,5})?$`)

func validPort(port, protocol string) bool {
	if !firewallPort.MatchString(port) || (protocol != "tcp" && protocol != "udp") {
		return false
	}
	first, last, found := strings.Cut(port, "-")
	start, _ := strconv.Atoi(first)
	if !found {
		return 1 <= start && start <= 65535
	}
	end, _ := strconv.Atoi(last)
	return 1 <= start && start <= end && end <= 65535
}
