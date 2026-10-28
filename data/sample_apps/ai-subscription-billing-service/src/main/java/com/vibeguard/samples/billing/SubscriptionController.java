package com.vibeguard.samples.billing;

import java.util.Map;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/subscriptions")
@PreAuthorize("hasRole('BILLING')")
public class SubscriptionController {
    private final JdbcTemplate jdbcTemplate;
    private final PaymentGatewayClient gateway;

    public SubscriptionController(JdbcTemplate jdbcTemplate, PaymentGatewayClient gateway) {
        this.jdbcTemplate = jdbcTemplate;
        this.gateway = gateway;
    }

    @GetMapping("/{id}")
    public Map<String, Object> subscription(@PathVariable long id) {
        return jdbcTemplate.queryForMap(
            "SELECT id, customer_id, plan, status FROM subscriptions WHERE id = ?", id);
    }

    @PostMapping("/{id}/charge")
    public Map<String, Object> charge(@PathVariable long id) {
        Map<String, Object> row = jdbcTemplate.queryForMap(
            "SELECT customer_id, monthly_price FROM subscriptions WHERE id = ?", id);
        return gateway.charge((String) row.get("customer_id"), row.get("monthly_price").toString());
    }
}
