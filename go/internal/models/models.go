// Package models contains the domain types for the OSV database.
package models

import "errors"

// ErrNotFound indicates that a requested entity was not found.
var ErrNotFound = errors.New("not found")

// ErrInvalidArgument indicates that an argument provided to a function or method is invalid.
var ErrInvalidArgument = errors.New("invalid argument")

// ErrSourceMismatch indicates that a vulnerability is owned by a different source repository.
var ErrSourceMismatch = errors.New("vulnerability owned by a different source")
