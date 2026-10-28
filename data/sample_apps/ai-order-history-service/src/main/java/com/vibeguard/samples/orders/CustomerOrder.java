package com.vibeguard.samples.orders;

import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import java.math.BigDecimal;
import java.time.Instant;

@Entity
public class CustomerOrder {
    @Id
    private Long id;
    private String customerId;
    private BigDecimal total;
    private Instant createdAt;
}
