// SPDX-License-Identifier: GPL-2.0-only
//
// Copyright (C) 2026 Sovereignite contributors

package sovereignitev1

import (
	"errors"
	"fmt"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

func TestErrorDetailOfFindsTheDetailOfAWrappedError(t *testing.T) {
	t.Parallel()
	tries := uint32(2)
	detail := &ErrorDetail{
		Reason: ErrorReason_ERROR_REASON_PIN_REFUSED,
		KeyHardware: &KeyHardwareStatus{Devices: []*KeyHardwareDevice{{
			Kind:         KeyHardwareKind_KEY_HARDWARE_KIND_HSM,
			SerialNumber: "DENK0000000",
			PinTriesLeft: &tries,
		}}},
	}
	err := fmt.Errorf("unlock: %w", NewError(codes.InvalidArgument, "the PIN is wrong", detail))
	if got := ErrorDetailOf(err); !proto.Equal(got, detail) {
		t.Errorf("ErrorDetailOf = %v, want %v", got, detail)
	}
	if code := status.Code(err); code != codes.InvalidArgument {
		t.Errorf("code = %v", code)
	}
}

func TestErrorDetailOfIsNilWithoutADetail(t *testing.T) {
	t.Parallel()
	for _, err := range []error{
		nil,
		errors.New("no status"),
		status.Error(codes.FailedPrecondition, "no detail"),
	} {
		if got := ErrorDetailOf(err); got != nil {
			t.Errorf("ErrorDetailOf(%v) = %v, want nil", err, got)
		}
	}
}
