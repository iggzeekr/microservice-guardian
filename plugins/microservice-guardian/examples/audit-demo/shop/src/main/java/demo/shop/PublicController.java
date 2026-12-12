package demo.shop;

import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/public")
public class PublicController {

    @PutMapping("/stock/{sku}/update")
    public void updateStock(@PathVariable String sku) {}
}
