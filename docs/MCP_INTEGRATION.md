# MCP Integration

`tap-mcp-server` lets an MCP client, such as an AI agent, shop at TAP merchants. The agent calls a tool, and the server signs the request with your agent key (RFC 9421), sends it to the merchant and returns the answer.

This guide takes you from a first check to the full tool reference.

## Quick Check

Install the server from the repository root:

```bash
cargo install --path tap-mcp-server
```

Then start it with a throwaway key and call the `verify_agent_identity` tool. No merchant is contacted:

```bash
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"smoke","version":"1"}}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"verify_agent_identity","arguments":{}}}' |
TAP_AGENT_ID=agent-123 \
TAP_AGENT_DIRECTORY=https://agent.example.com \
TAP_SIGNING_KEY="$(openssl rand -hex 32)" \
tap-mcp-server 2>/dev/null
```

The server answers with one JSON line per request. The text of the second answer is the health report:

```json
{
  "status": "healthy",
  "version": "0.4.0",
  "agent_id": "agent-123",
  "uptime_secs": 0,
  "checks": [
    { "name": "signing_key", "status": "pass", "message": "Ed25519 signing key loaded successfully" },
    { "name": "jwks_generation", "status": "pass", "message": "JWKS generated successfully" }
  ]
}
```

The server speaks MCP over stdio only. Logs go to standard error.

## Connect an MCP Client

Add the server to your client configuration. The file location and format depend on the client:

```json
{
  "mcpServers": {
    "tap": {
      "command": "tap-mcp-server",
      "env": {
        "TAP_AGENT_ID": "your-agent-id",
        "TAP_AGENT_DIRECTORY": "https://your-agent-directory.com",
        "TAP_SIGNING_KEY": "output-of-openssl-rand-hex-32"
      }
    }
  }
}
```

The server takes one optional argument, `--print-jwks`, which prints your public JWKS and exits (see [Signing Key](../README.md#signing-key)). It refuses to start with any other argument.

`TAP_SIGNING_KEY` holds the key itself, never a file path or PEM text. The [README](../README.md#signing-key) describes all environment variables, the RSA-PSS option and [merchant credentials](../README.md#merchant-credentials).

Merchants verify your signatures with the public key published in your agent directory, so use a persistent key there, not the throwaway one from the quick check.

## Tools

The server has 12 tools. `tools/list` returns their JSON schemas.

### Arguments Every Merchant Tool Takes

All tools except `verify_agent_identity` require these:

| Argument | Rules |
|----------|-------|
| `merchant_url` | HTTPS base URL of the merchant, without a query or the configured `api_prefix`. The tool appends the path |
| `consumer_id` | 1 to 64 characters: letters, digits, `-` and `_` |

Tools marked "Context" below also require the consumer context, which the server signs into an ACRO:

| Argument | Content |
|----------|---------|
| `country_code` | ISO 3166-1 alpha-2 country code |
| `zip` | Postal code |
| `ip_address` | Consumer IP address |
| `user_agent` | Consumer user agent |
| `platform` | Consumer platform |

### Tool Reference

| Tool | Context | Other arguments (optional in brackets) | Request to the merchant |
|------|---------|----------------------------------------|-------------------------|
| `browse_merchant` | Yes | | `GET /catalog` |
| `get_products` | Yes | [`category`], [`search`], [`page`], [`per_page`] | `GET /products` |
| `get_product` | Yes | `product_id` | `GET /products/{product_id}` |
| `add_to_cart` | No | `product_id`, `quantity`, [`cart_id`], [`variant_id`] | `POST /cart/add` |
| `get_cart` | Yes | `cart_id` | `GET /cart` |
| `update_cart_item` | No | `cart_id`, `item_id`, `quantity` | `PUT /cart/items/{item_id}` |
| `remove_from_cart` | Yes | `cart_id`, `item_id` | `DELETE /cart/items/{item_id}` |
| `create_order` | No | `cart_id`, `shipping_address`, [`billing_address`], [`delivery_option`], [`promo_code`] | `POST /orders` |
| `get_order` | Yes | `order_id` | `GET /orders/{order_id}` |
| `process_payment` | No | `order_id`, `payment_method`, `merchant_public_key_pem` | `POST /checkout` |
| `checkout_with_tap` | Yes | `intent` | `POST /checkout` |
| `verify_agent_identity` | No | takes no arguments | none |

The table shows default paths and names. A [merchant configuration file](../README.md#merchant-configuration-toml) can change the paths, add a prefix, rename fields and select offset or cursor pagination.

`page` defaults to 1 and `per_page` to 20.

`cart_id`, `product_id`, `variant_id`, `order_id` and `item_id` follow the same character rules as `consumer_id` in every tool that takes them. An invalid ID is rejected before a request is sent:

```json
{ "content": [{ "type": "text", "text": "failed to deserialize parameters: Invalid input: order_id must contain only alphanumeric characters, hyphens, and underscores" }], "isError": true }
```

The server adds `consumer_id` to every merchant request as a query parameter. Other values travel as follows:

- **Query:** `cart_id` for `get_cart`, `update_cart_item` and `remove_from_cart`; `intent`; filters and paging.
- **JSON body:** `cart_id` for `add_to_cart` and `create_order`, along with their other arguments; `quantity` for `update_cart_item`; `order_id` and the encrypted payment data for `process_payment`.

### What the Tools Return

Every result is one text block.

| Tools | Text |
|-------|------|
| `get_products` | JSON with `products`, `total`, `page`, `per_page` |
| `get_product` | JSON product |
| `add_to_cart`, `get_cart`, `update_cart_item`, `remove_from_cart` | JSON cart with `cart_id`, `items`, `subtotal`, `tax`, `shipping`, `total`, `currency` |
| `create_order`, `get_order` | JSON order |
| `process_payment` | JSON with `transaction_id`, `status`, `order_id`, `amount`, `currency`, `message` |
| `browse_merchant`, `checkout_with_tap` | A fixed two-line confirmation |
| `verify_agent_identity` | JSON health report |

Money values are decimal strings, for example `"10.79"`.

`browse_merchant` and `checkout_with_tap` confirm that the merchant accepted the request and do not return the merchant's response body. Use `get_products` to read the catalog.

`checkout_with_tap` sends no payment data. To pay for an order, use `process_payment`.

## Example: Buy a Product

An agent typically calls `get_products`, `add_to_cart`, `create_order` and then `process_payment`.

A `tools/call` request for the first step:

```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "method": "tools/call",
  "params": {
    "name": "get_products",
    "arguments": {
      "merchant_url": "https://merchant.example.com",
      "consumer_id": "user-123",
      "country_code": "US",
      "zip": "94103",
      "ip_address": "203.0.113.10",
      "user_agent": "Mozilla/5.0",
      "platform": "macOS",
      "per_page": 10
    }
  }
}
```

Arguments of `create_order`:

```json
{
  "merchant_url": "https://merchant.example.com",
  "consumer_id": "user-123",
  "cart_id": "cart-1",
  "shipping_address": {
    "name": "Jane Doe",
    "street": "1 Main Street",
    "city": "San Francisco",
    "state": "CA",
    "postal_code": "94103",
    "country": "US"
  }
}
```

`billing_address` defaults to the shipping address. An address also accepts `phone`.

### Payment Methods

`process_payment` encrypts `payment_method` for the merchant's RSA public key (`merchant_public_key_pem`) before sending it. `type` selects the variant, and all fields of a variant are required strings:

| `type` | Fields |
|--------|--------|
| `card` | `card_number`, `expiry_month`, `expiry_year`, `cvv`, `cardholder_name` |
| `bank_account` | `account_number`, `routing_number`, `account_type` (`checking` or `savings`), `account_holder_name` |
| `digital_wallet` | `wallet_type`, `wallet_token`, `account_holder_name` |

> [!CAUTION]
> Payment values pass through the MCP client and its model before they reach the server. Use a client you trust with this data, and do not log tool arguments.

## Errors

A call fails in one of two forms.

Arguments that do not match the schema, including invalid IDs, produce a tool result with `isError: true`:

```json
{ "content": [{ "type": "text", "text": "failed to deserialize parameters: missing field `country_code`" }], "isError": true }
```

Everything else produces a JSON-RPC error whose message says what failed:

```json
{ "code": -32600, "message": "get_order failed: Invalid merchant URL: URL must use HTTPS" }
```

| Message contains | What to do |
|------------------|------------|
| `Invalid merchant URL` | Use a remote HTTPS URL |
| `Invalid input` or `Invalid consumer ID` | Fix the argument named in the message |
| `Rate limit exceeded` | Wait and call again |
| `Circuit breaker is open` | The merchant failed repeatedly. Wait a minute |
| `HTTP request failed` | Check that the merchant is reachable |

If the message says `do not retry`, a call that changes merchant state (cart, order or payment) may have taken effect. Check the state with `get_cart` or `get_order` first.

## Limits and Reliability

- All merchant tools share 10 calls per second with a burst of 5. A call over the limit does not reach the merchant.
- `process_payment` also allows 1 call per second per consumer, with a burst of 3.
- Only the `GET` tools are retried on transient failures. After 5 consecutive failures, a circuit breaker rejects `GET` calls to that origin for 60 seconds.
- Calls that change merchant state are sent once.

## Local Testing

To try the tools against a mock merchant on your machine, set `TAP_ALLOW_LOOPBACK=1`. The server then accepts `http` and `https` URLs on `localhost` and `127.0.0.1`. Do not set it in production.

## Using the Library Instead

To build your own server or agent, call the functions in `tap_mcp_bridge::mcp` directly. They take a `TapSigner`, a merchant and a parameter struct. The library also has [subscription functions](../README.md#subscriptions) that the server does not expose as tools. See the [API documentation](https://docs.rs/tap-mcp-bridge).

## References

- [Model Context Protocol](https://modelcontextprotocol.io/)
- [README](../README.md)
- [TAP specification notes](TAP_SPECIFICATION.md)
