//go:build !windows
// +build !windows

package main

import "fmt"

func main() {
	fmt.Println("enpass-popup is a Windows-only lightweight hotkey UI.")
}
