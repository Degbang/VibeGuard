package com.vibeguard.samples.warehouse;

import java.util.List;
import java.util.Map;
import java.util.Set;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/stock")
@PreAuthorize("hasRole('WAREHOUSE')")
public class StockController {
    private static final Set<String> SORTABLE_COLUMNS = Set.of("sku", "quantity", "location");
    private final JdbcTemplate jdbcTemplate;

    public StockController(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    @GetMapping
    public List<Map<String, Object>> stock(@RequestParam(defaultValue = "sku") String sort) {
        String column = SORTABLE_COLUMNS.contains(sort) ? sort : "sku";
        return jdbcTemplate.queryForList("SELECT sku, quantity, location FROM stock ORDER BY " + column);
    }
}
