package com.vibeguard.samples.events;

import jakarta.validation.constraints.NotBlank;

public record EventRequest(@NotBlank String title, @NotBlank String startsAt) {
}
