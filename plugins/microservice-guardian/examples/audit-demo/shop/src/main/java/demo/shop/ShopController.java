package demo.shop;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/orders")
public class ShopController {

    @PostMapping("/{id}/refund")
    public void refund(@PathVariable Long id) {}

    @PreAuthorize("hasRole('ADMIN')")
    @DeleteMapping("/{id}")
    public void delete(@PathVariable Long id) {}

    @GetMapping("/user/{userId}")
    public Object byUser(@PathVariable Long userId) { return null; }

    @GetMapping("/mine")
    public Object mine(@RequestHeader("X-Username") String user) { return null; }

    @PostMapping
    public Object create(@RequestBody Object body) { return null; }
}
