package com.vibeguard.samples.coupons;

import java.util.Map;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/coupons")
public class CouponController {
    private final JdbcTemplate jdbcTemplate;

    public CouponController(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    @GetMapping("/{code}/validate")
    public Map<String, Object> validate(@PathVariable String code) {
        Integer discount = jdbcTemplate.queryForObject(
            "SELECT discount_percent FROM coupons WHERE code = '" + code + "' AND expires_at > now()",
            Integer.class);
        return Map.of("code", code, "discountPercent", discount);
    }
}
