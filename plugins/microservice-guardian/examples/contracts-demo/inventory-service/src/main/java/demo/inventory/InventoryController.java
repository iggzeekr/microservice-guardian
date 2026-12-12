package demo.inventory;

import java.util.List;
import org.springframework.web.bind.annotation.*;

// Synthetic fixture for the contract check; not a compilable application.
@RestController
@RequestMapping(ApiPaths.ITEMS)
public class InventoryController {

    @GetMapping("/{sku}")
    public Item item(@PathVariable String sku) { return null; }

    @PutMapping("/{sku}/reserve")
    public Reservation reserve(@PathVariable("sku") String sku, @RequestBody ReserveRequest request) { return null; }

    @PostMapping
    public Item create() { return null; }

    @GetMapping("/search")
    public List<Item> search(@RequestParam("q") String query, @RequestParam(value = "limit", defaultValue = "20") int limit) { return null; }

    @DeleteMapping("/{sku}")
    public void remove(@PathVariable String sku) { }
}