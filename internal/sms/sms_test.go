package sms

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

func TestSinkRecordsAndBounds(t *testing.T) {
	var s Sink
	for i := range sinkLimit + 2 {
		if err := s.Send(context.Background(), "+12025550100", fmt.Sprint(i)); err != nil {
			t.Fatal(err)
		}
	}
	got := s.Messages("+12025550100")
	if len(got) != sinkLimit || got[0].Body != "2" || len(s.Messages("+12025550101")) != 0 {
		t.Fatalf("sink kept %d messages, first %q", len(got), got[0].Body)
	}
}

func TestAWSStubRefuses(t *testing.T) {
	var s Sender = AWS{}
	if err := s.Send(context.Background(), "+12025550100", "x"); !errors.Is(err, ErrDisabled) {
		t.Fatal(err)
	}
}
