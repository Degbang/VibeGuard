package com.vibeguard.samples.products;

import java.util.List;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

@Repository
public class ProductRepository {
    private final JdbcTemplate jdbcTemplate;

    public ProductRepository(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    public List<Product> listSorted(String sortBy, String direction) {
        StringBuilder sql = new StringBuilder("SELECT id, name, price FROM products ORDER BY ");
        sql.append(sortBy).append(" ").append(direction);
        return jdbcTemplate.query(sql.toString(),
            (rs, rowNum) -> new Product(rs.getLong("id"), rs.getString("name"), rs.getBigDecimal("price")));
    }
}
