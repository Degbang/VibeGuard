package com.vibeguard.samples.tickets;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;

public record TicketRequest(@Email String email, @NotBlank String subject, @NotBlank String body) {
}
