package com.vibeguard.samples.adminusers;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.HashMap;
import java.util.Map;
import javax.sql.DataSource;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/admin/users")
public class AdminUserController {
    private final DataSource dataSource;

    public AdminUserController(DataSource dataSource) {
        this.dataSource = dataSource;
    }

    @GetMapping("/{username}")
    public Map<String, Object> lookup(@PathVariable String username) throws Exception {
        try (Connection connection = dataSource.getConnection();
             Statement statement = connection.createStatement()) {
            ResultSet rs = statement.executeQuery("SELECT id, username, email, role FROM app_users WHERE username = '" + username + "'");
            Map<String, Object> user = new HashMap<>();
            if (rs.next()) {
                user.put("id", rs.getLong("id"));
                user.put("username", rs.getString("username"));
                user.put("email", rs.getString("email"));
                user.put("role", rs.getString("role"));
            }
            return user;
        }
    }
}
