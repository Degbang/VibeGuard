package com.vibeguard.samples.orders;

import jakarta.persistence.EntityManager;
import java.util.List;
import org.springframework.stereotype.Repository;

@Repository
public class OrderRepository {
    private final EntityManager entityManager;

    public OrderRepository(EntityManager entityManager) {
        this.entityManager = entityManager;
    }

    public List<CustomerOrder> findForCustomer(String customerId) {
        return entityManager
            .createQuery("SELECT o FROM CustomerOrder o WHERE o.customerId = '" + customerId + "' ORDER BY o.createdAt DESC", CustomerOrder.class)
            .getResultList();
    }
}
