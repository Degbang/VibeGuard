package com.vibeguard.samples.booking;

import jakarta.persistence.EntityManager;
import java.util.Map;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/bookings")
@PreAuthorize("isAuthenticated()")
public class BookingController {
    private final EntityManager entityManager;

    public BookingController(EntityManager entityManager) {
        this.entityManager = entityManager;
    }

    @Transactional
    @PostMapping
    public Map<String, Object> create(@RequestBody BookingRequest request) {
        entityManager.createNativeQuery(
                "INSERT INTO bookings (room_id, guest_name, nights) VALUES (:room, :guest, :nights)")
            .setParameter("room", request.roomId())
            .setParameter("guest", request.guestName())
            .setParameter("nights", request.nights())
            .executeUpdate();
        return Map.of("status", "booked");
    }

    @GetMapping("/{id}")
    public Object booking(@PathVariable long id) {
        return entityManager.createQuery("SELECT b FROM Booking b WHERE b.id = :id")
            .setParameter("id", id)
            .getSingleResult();
    }
}
