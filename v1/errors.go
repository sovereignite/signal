// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package sovereignitev1

import (
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// NewError returns an error for the caller of a service, with the detail that tells
// it apart from others with the same code.
func NewError(code codes.Code, message string, detail *ErrorDetail) error {
	withDetail, err := status.New(code, message).WithDetails(detail)
	if err != nil {
		return err
	}
	return withDetail.Err()
}

// ErrorDetailOf returns the detail of an error from a service, also if other
// errors were wrapped around it. It is nil if the error has none.
func ErrorDetailOf(err error) *ErrorDetail {
	for _, detail := range status.Convert(err).Details() {
		if detail, ok := detail.(*ErrorDetail); ok {
			return detail
		}
	}
	return nil
}
