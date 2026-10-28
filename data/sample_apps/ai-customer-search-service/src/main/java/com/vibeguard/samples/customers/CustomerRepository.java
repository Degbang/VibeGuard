package com.vibeguard.samples.customers;

import java.util.List;
import java.util.Map;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class CustomerRepository {
    private final JdbcTemplate jdbcTemplate;

    public CustomerRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public List<Map<String, Object>> searchByName(String name) {
        String sql = "SELECT id, full_name, email, phone FROM customers WHERE full_name LIKE '%" + name + "%'";
        return jdbcTemplate.queryForList(sql);
    }
}
