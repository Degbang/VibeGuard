package com.example.fixtures;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.List;
import javax.persistence.EntityManager;
import org.springframework.jdbc.core.JdbcTemplate;

// Test fixture: every query method below builds SQL from a caller-supplied
// value (CWE-89). Line numbers are asserted in tests/test_cwe_89.py.
public class SqlInjectionRepository {
    private JdbcTemplate jdbcTemplate;
    private EntityManager entityManager;
    private Connection connection;

    public List<?> byName(String name) {
        return jdbcTemplate.queryForList("SELECT * FROM users WHERE name = '" + name + "'");
    }

    public ResultSet byId(String id) throws Exception {
        Statement statement = connection.createStatement();
        String sql = "SELECT * FROM orders WHERE id = " + id;
        return statement.executeQuery(sql);
    }

    public List<?> search(String term) {
        return entityManager.createQuery(String.format("SELECT u FROM User u WHERE u.email LIKE '%%%s%%'", term)).getResultList();
    }

    public List<?> sorted(String column) {
        StringBuilder query = new StringBuilder("SELECT * FROM products ORDER BY ");
        query.append(column);
        return jdbcTemplate.query(query.toString(), (rs, row) -> rs.getString(1));
    }

    public int deleteWhere(String status) {
        String sql = "DELETE FROM sessions";
        sql += " WHERE status = '" + status + "'";
        return this.jdbcTemplate.update(sql);
    }

    public List<?> report(String region) {
        return entityManager.createNativeQuery("SELECT * FROM sales WHERE region = '%s'".formatted(region)).getResultList();
    }
}
