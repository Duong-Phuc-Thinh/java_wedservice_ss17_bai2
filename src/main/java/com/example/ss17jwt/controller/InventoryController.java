package com.example.ss17jwt.controller;

import java.util.Map;
import java.util.UUID;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/inventory/products")
public class InventoryController {

    @PostMapping
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<String> addProduct(@RequestBody Map<String, Object> request) {
        return ResponseEntity.ok("San pham da duoc them: " + request.getOrDefault("name", "unknown"));
    }

    @PutMapping("/{id}/quantity")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<String> updateQuantity(
        @PathVariable UUID id,
        @RequestBody Map<String, Object> request
    ) {
        return ResponseEntity.ok(
            "So luong san pham " + id + " da cap nhat thanh " + request.getOrDefault("quantity", 0)
        );
    }

    @DeleteMapping("/{id}")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<String> deleteProduct(@PathVariable UUID id) {
        return ResponseEntity.ok("San pham " + id + " da duoc xoa");
    }
}
