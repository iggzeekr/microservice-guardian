package demo.order;

import java.util.List;
import org.springframework.cloud.openfeign.FeignClient;
import org.springframework.web.bind.annotation.*;

// Synthetic fixture with deliberate contract defects; not a compilable application.
@FeignClient(name = "inventory", url = "${services.inventory.url}", path = "/items")
public interface InventoryClient {

    @GetMapping("/{sku}")
    Item item(@PathVariable("sku") String sku);                                 // OK

    @PostMapping("/{sku}/reserve")
    Reservation reserve(@PathVariable("sku") String sku, @RequestBody ReserveRequest request); // METHOD_MISMATCH: server uses PUT

    @GetMapping("/{sku}/history")
    List<Movement> history(@PathVariable("sku") String sku);                    // MISSING on the server

    @PostMapping
    Item create(@RequestBody NewItem item);                                     // WARN: server declares no @RequestBody

    @GetMapping("/search")
    List<Item> search(@RequestParam("limit") int limit);                        // WARN: required 'q' not sent
}