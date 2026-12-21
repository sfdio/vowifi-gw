// Package sms describes the boundary between preparing an SMS and sending it.
package sms

import "errors"

type notSubmitted struct{ cause error }

func (e *notSubmitted) Error() string { return e.cause.Error() }
func (e *notSubmitted) Unwrap() error { return e.cause }

// NotSubmitted marks an error only when no part of the message has been
// handed to the transport. Once a write starts, even a timeout is ambiguous.
func NotSubmitted(err error) error {
	if err == nil {
		return nil
	}
	return &notSubmitted{cause: err}
}

func IsNotSubmitted(err error) bool {
	var target *notSubmitted
	return errors.As(err, &target)
}
