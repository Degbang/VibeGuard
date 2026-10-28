package com.example.fixtures;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.util.List;
import java.util.Map;
import javax.persistence.EntityManager;
import org.springframework.jdbc.core.JdbcTemplate;

// Test fixture: no CWE-89. Values travel as bound parameters, and every SQL
// string is fixed at compile time, even when split across lines.
public class SafeSqlRepository {
    private static final String TABLE = "users";
    private static final int PAGE_SIZE = 50;
    private JdbcTemplate jdbcTemplate;
    private EntityManager entityManager;
    private Connection connection;
    private Map<String, String> cache;

    public List<?> byName(String name) {
        return jdbcTemplate.queryForList("SELECT * FROM users WHERE name = ?", name);
    }

    public PreparedStatement byId() throws Exception {
        return connection.prepareStatement("SELECT * FROM orders " + "WHERE id = ?");
    }

    public List<?> search(String term) {
        return entityManager.createQuery("SELECT u FROM User u WHERE u.email = :email")
            .setParameter("email", term)
            .getResultList();
    }

    public List<?> page() {
        String sql = "SELECT * FROM " + TABLE + " LIMIT " + PAGE_SIZE;
        return jdbcTemplate.queryForList(sql);
    }

    public List<?> status(boolean active) {
        return jdbcTemplate.queryForList("SELECT * FROM jobs WHERE active = " + (active ? "1" : "0"));
    }

    public void touch(String key) {
        cache.put("seen-" + key, key);
        update("seen-" + key);
    }

    private void update(String label) {
    }
}
