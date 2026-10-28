package com.vibeguard.samples.invoices;

import jakarta.persistence.EntityManager;
import java.util.List;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/reports/invoices")
public class InvoiceReportController {
    private final EntityManager entityManager;

    public InvoiceReportController(EntityManager entityManager) {
        this.entityManager = entityManager;
    }

    @PreAuthorize("hasRole('FINANCE')")
    @GetMapping
    public List<?> report(@RequestParam String from, @RequestParam String to) {
        return entityManager.createNativeQuery(String.format(
                "SELECT invoice_no, customer_name, amount FROM invoices WHERE issued_on BETWEEN '%s' AND '%s'",
                from, to))
            .getResultList();
    }
}
