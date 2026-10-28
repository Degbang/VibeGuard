package com.vibeguard.samples.booking;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Positive;

public record BookingRequest(@Positive long roomId, @NotBlank String guestName, @Positive int nights) {
}
