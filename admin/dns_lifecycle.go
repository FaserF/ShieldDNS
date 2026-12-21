package main

import (
	"bufio"
	"context"
	"io"
	"log/slog"

	"os"
	"os/exec"

	"sync"

	"time"
)

func startCoreDNS(ctx context.Context) {
	if testMode {
		return
	}
	if !coreDNSLoopActive.CompareAndSwap(false, true) {
		return
	}
	defer coreDNSLoopActive.Store(false)
	for {
		select {
		case <-ctx.Done():
			dnsCmdLock.Lock()
			cmd := dnsCmd
			dnsCmdLock.Unlock()
			if cmd != nil && cmd.Process != nil {
				cmd.Process.Signal(os.Interrupt)
			}
			return
		default:
			dnsCmdLock.Lock()
			if dnsCmd != nil && dnsCmd.Process != nil {
				dnsCmdLock.Unlock()
				select {
				case <-ctx.Done():
					return
				case <-time.After(1 * time.Second):
					continue
				}
			}

			slog.Info("Starting CoreDNS")
			cmd := exec.CommandContext(ctx, "coredns", "-conf", CorefilePath)
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				slog.Error("Error creating CoreDNS stdout pipe", "error", err)
				dnsCmdLock.Unlock()
				time.Sleep(1 * time.Second)
				continue
			}
			stderr, err := cmd.StderrPipe()
			if err != nil {
				slog.Error("Error creating CoreDNS stderr pipe", "error", err)
				dnsCmdLock.Unlock()
				time.Sleep(1 * time.Second)
				continue
			}

			if err := cmd.Start(); err != nil {
				slog.Error("Error starting CoreDNS (executable missing or permission denied?)", "error", err)
				dnsCmdLock.Unlock()
				select {
				case <-ctx.Done():
					return
				case <-time.After(1 * time.Second):
					continue
				}
			}

			dnsCmd = cmd
			coreDNSEverStarted.Store(true)
			dnsCmdLock.Unlock()

			var pipeWG sync.WaitGroup
			pipeWG.Add(2)

			go func(reader io.Reader) {
				defer pipeWG.Done()
				scanner := bufio.NewScanner(reader)
				for scanner.Scan() {
					line := scanner.Text()
					debug := debugModeAtomic.Load()
					if debug {
						slog.Info(line, "source", "coredns")
					}
					select {
					case logQueue <- line:
					default:
						// Queue full, drop log to avoid blocking CoreDNS under extreme load
						if dropped := logDropCount.Add(1); dropped%1000 == 1 {
							slog.Warn("CoreDNS log queue full, dropping lines", "total_dropped", dropped)
						}
					}
				}
			}(stdout)

			go func(reader io.Reader) {
				defer pipeWG.Done()
				scanner := bufio.NewScanner(reader)
				for scanner.Scan() {
					line := scanner.Text()
					slog.Error(line, "source", "coredns-err")
					AddSystemLog("[CoreDNS-ERR] " + line)
				}
			}(stderr)

			pipeWG.Wait()
			_ = cmd.Wait()

			dnsCmdLock.Lock()
			dnsCmd = nil
			dnsCmdLock.Unlock()

			select {
			case <-ctx.Done():
				return
			default:
				slog.Warn("CoreDNS exited. Restarting...")
				time.Sleep(1 * time.Second)
			}
		}
	}
}

func restartCoreDNS() {
	if testMode {
		return
	}
	dnsCmdLock.Lock()
	running := dnsCmd != nil && dnsCmd.Process != nil
	dnsCmdLock.Unlock()

	if running {
		slog.Info("CoreDNS config/lists updated. CoreDNS reloading in-place via reload plugin.")
		return
	}
	slog.Info("CoreDNS not running. Starting CoreDNS process...")
	go startCoreDNS(appCtx)
}

func forceRestartCoreDNS() {
	if testMode {
		return
	}
	dnsCmdLock.Lock()
	cmd := dnsCmd
	dnsCmdLock.Unlock()

	if cmd != nil && cmd.Process != nil {
		slog.Info("Force restarting CoreDNS process...")
		_ = cmd.Process.Signal(os.Interrupt)
		go func(c *exec.Cmd) {
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				dnsCmdLock.Lock()
				stillSame := dnsCmd == c
				dnsCmdLock.Unlock()
				if !stillSame {
					return
				}
				time.Sleep(100 * time.Millisecond)
			}
			dnsCmdLock.Lock()
			stillSame := dnsCmd == c
			dnsCmdLock.Unlock()
			if stillSame && c.Process != nil {
				_ = c.Process.Kill()
			}
		}(cmd)
	} else {
		go startCoreDNS(appCtx)
	}
}
