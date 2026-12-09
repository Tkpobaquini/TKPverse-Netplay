# TKPverse Netplay Signaling Server (Rust · Render)

Fork endurecido del servidor de señalización `EmulatorJS-Netplay` (rama `rust`) para TKPverse.

## Variables de entorno (Render)

| Variable | Requerida | Valor por defecto | Descripción |
| :--- | :--- | :--- | :--- |
| `PORT` | Automática en Render | `3000` | Puerto HTTP/WebSocket donde escucha Axum. |
| `ALLOWED_ORIGINS` | Recomendada en producción | *(vacía = permite orígenes con advertencia en logs)* | Lista separada por comas de orígenes permitidos en CORS HTTP y handshake WebSocket/Socket.IO, por ejemplo: `https://tkpverse.netlify.app,http://localhost:3000`. |
| `MAX_ROOMS` | Opcional | `50` | Límite máximo de salas activas simultáneas en memoria. |

## Compilación local

```bash
cargo check
cargo build --release
```
