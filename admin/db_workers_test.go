package main

import (
	"errors"
	"testing"
)

func TestIsTransientDBConnError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "nil", err: nil, want: false},
		{name: "mysql 1040 too many connections", err: errors.New("Error 1040: Too many connections"), want: true},
		{name: "invalid connection", err: errors.New("invalid connection"), want: true},
		{name: "bad connection", err: errors.New("driver: bad connection"), want: true},
		{name: "connection reset by peer", err: errors.New("read tcp: connection reset by peer"), want: true},
		{name: "postgres 57P03", err: errors.New("SQLSTATE 57P03"), want: true},
		{name: "unrelated error", err: errors.New("duplicate key value violates unique constraint"), want: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := isTransientDBConnError(tc.err); got != tc.want {
				t.Fatalf("isTransientDBConnError(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}
