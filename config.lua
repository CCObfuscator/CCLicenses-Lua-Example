-- Values of YOUR application: console > Applications > Integration.
--
-- Keep them inside the program. In an editable file (json, .env...) anyone could replace the address
-- and the public key, and point the program to a fake server.
-- None of them is secret. Never add your seller key here.
return {
  api_url = "https://YOUR-LICENSES-HOST/api/v1/",
  app_name = "YOUR_APP_NAME",
  owner_id = "YOUR_OWNER_ID",
  public_key = "YOUR_PUBLIC_KEY", -- 64 hex characters

  -- Sent when connecting. "Minimum client build" in App settings can reject old versions.
  version = "1.0.0",

  -- Optional TLS pins: base64 SHA-256 of the public key of the server certificate. Leave it empty to
  -- use normal certificate checks. If you use it, always add a second backup pin (see README).
  tls_pins = {},

  -- How often the license is checked again, in seconds. Must stay below 120.
  check_every = 60,
}
