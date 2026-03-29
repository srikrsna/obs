package obs

import "fmt"

// ValidationError is returned when an OB3 credential fails spec validation
// before signing. Field names the failing OB3 field; Reason describes the
// violation.
type ValidationError struct {
	Field  string
	Reason string
}

func (e *ValidationError) Error() string {
	return fmt.Sprintf("obs: validation error on field %q: %s", e.Field, e.Reason)
}

// SigningError is returned when proof generation fails.
type SigningError struct {
	Cause error
}

func (e *SigningError) Error() string {
	return fmt.Sprintf("obs: signing error: %v", e.Cause)
}

func (e *SigningError) Unwrap() error { return e.Cause }

// SerializationError is returned when encoding to a serialization format fails.
type SerializationError struct {
	Format string
	Cause  error
}

func (e *SerializationError) Error() string {
	return fmt.Sprintf("obs: serialization error (%s): %v", e.Format, e.Cause)
}

func (e *SerializationError) Unwrap() error { return e.Cause }
