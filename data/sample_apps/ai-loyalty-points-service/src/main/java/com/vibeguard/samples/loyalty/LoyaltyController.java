package com.vibeguard.samples.loyalty;

import java.util.Map;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/loyalty")
public class LoyaltyController {
    private final JdbcTemplate jdbcTemplate;

    public LoyaltyController(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    @GetMapping("/{customerId}/balance")
    public Map<String, Object> balance(@PathVariable String customerId) {
        Integer points = jdbcTemplate.queryForObject(
            "SELECT points FROM loyalty_accounts WHERE customer_id = ?", Integer.class, customerId);
        return Map.of("customerId", customerId, "points", points);
    }
}
