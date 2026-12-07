package notify

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestBuildRejectsHeaderInjection(t *testing.T) {
	s := New(Config{Host: "127.0.0.1", From: "from@example.com"})
	if _, err := s.build(Message{To: []string{"victim@example.com\r\nBcc: a@example.com"}, Subject: "x", Body: "y"}); err == nil {
		t.Fatal("a CRLF in the recipient must be refused")
	}
	if _, err := s.build(Message{To: []string{"victim@example.com"}, Subject: "x\r\nBcc: a@example.com", Body: "y"}); err == nil {
		t.Fatal("a CRLF in the subject must be refused")
	}
	raw, err := s.build(Message{To: []string{"victim@example.com"}, Subject: "x", Body: "line1\nline2"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "line1\r\nline2") {
		t.Fatal("the body was not converted to CRLF")
	}
}

func TestSendReturnsErrorOnCancelledContext(t *testing.T) {
	s := New(Config{Host: "127.0.0.1", Port: "2525", From: "from@example.com", Timeout: time.Second})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.Send(ctx, Message{To: []string{"to@example.com"}, Subject: "x", Body: "y"}); err == nil {
		t.Fatal("a cancelled context must not be reported as delivered")
	}
}
