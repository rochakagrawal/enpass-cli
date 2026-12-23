//go:build !darwin && !linux

package broker

import (
	"errors"
	"net"
)

func peerFromConn(*net.UnixConn) (Peer, error) {
	return Peer{}, errors.New("peer credential lookup unsupported on this platform")
}
