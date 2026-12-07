# Contratos

## Módulos y responsables
| Archivo en `src/` | Rol |
|---|---|
| `evento.rs`, `error.rs`, `codificacion.rs`, `paquete.rs`, `acuse.rs` (tipos) | Común |
| `cripto/hashes.rs`, `cripto/camellia_gcm.rs`, `cripto/rsa_llaves.rs`, `emisor_flujo.rs` | Emisor |
| `receptor_flujo.rs`, firma del acuse | Receptor |
| `red/servidor.rs`, `red/cliente.rs`, `red/mac.rs`, `red/descubrimiento.rs`, `red/emparejamiento.rs` | Red |

La interfaz no hace criptografía ni red, solo llama a la librería desde otro hilo.

## Formatos
- Binarios en base64 estándar. Hashes en hexadecimal minúsculas.
- **Codificación con largo (`lp`)**: cada campo como `[u32 big-endian con el largo][bytes]`.
- RSA 3072, OAEP-SHA256 para cifrar y PSS-SHA256 para firmar.
- Camellia-256-GCM por bloques (ver abajo): llave de 32 bytes por mensaje.
- Huella: SHA-256 de la llave pública (DER SPKI), primeros 16 bytes en mayúsculas, 8 grupos de 4.

## Archivos grandes
Se debe poder enviar archivos de 1 a 2 GB. Por eso:
- **Nada carga el contenido completo en memoria.** Se lee y escribe por bloques; los hashes son incrementales.
- Contenido máximo: 4 GiB. Antes de empezar se comprueba que haya espacio en disco.
- El emisor cifra a un archivo temporal, calcula los hashes y luego lo envía. El receptor guarda lo que llega en disco y valida desde ahí.
- Los temporales se borran siempre, haya éxito o fallo.
- La interfaz muestra el avance en bytes.

## Cifrado por bloques
- Bloques de 1 MiB, cada uno se cifra con GCM y lleva su etiqueta de 16 bytes. El último puede ser más corto.
- Nonce de cada bloque (12 bytes): `prefijo (7, aleatorio) || contador (u32 big-endian, desde 0) || último (1 byte: 1 en el último, 0 en los demás)`.
- Así se detecta si un bloque se altera, cambia de lugar, se repite o falta el final.

## Paquete (`POST /mensaje`)
Cuerpo binario (`application/octet-stream`):

`[u32 big-endian: largo del encabezado][encabezado JSON][bloques cifrados seguidos]`

El encabezado mide como máximo 64 KiB:
```json
{
  "version": 1,
  "id": "uuid-v4",
  "fecha": "RFC 3339 en UTC",
  "nonce": "base64 del prefijo de 7 bytes",
  "password_cifrado": "base64",
  "sha384_original": "hex",
  "sha512_cifrado": "hex",
  "blake2_password": "hex",
  "huella_emisor": "huella",
  "firma": "base64"
}
```
- Texto claro que se cifra: `lp(nombre_archivo) || contenido`. En un mensaje de texto el nombre va vacío.
- `sha384_original`: solo del contenido, sin el nombre.
- `sha512_cifrado`: del prefijo del nonce seguido de todos los bloques cifrados.
- `blake2_password`: Blake2b-512 de los bytes de `password_cifrado`.
- Datos asociados de GCM, iguales en cada bloque: `lp(version) lp(id) lp(fecha)`, como texto.
- `firma`: sobre `lp` de todos los campos anteriores, en el orden mostrado, tal como van en el JSON. Cubre los bloques a través de `sha512_cifrado`.

## Acuse (respuesta de `POST /mensaje`)
```json
{
  "id": "el del paquete, vacío si no se pudo leer",
  "sha512_paquete": "hex del cuerpo recibido",
  "ok": true,
  "paso_fallido": null,
  "eventos": [{ "paso": "9 Blake2", "ok": true, "detalle": "coincide" }],
  "firma": "base64"
}
```
`firma`, del receptor: `lp(id) lp(sha512_paquete) lp(ok) lp(paso_fallido)` y por cada evento `lp(paso) lp(ok) lp(detalle)`. `ok` se escribe `true` o `false`, sin fallo, `paso_fallido` va vacío.

## Pasos
Emisor: `2 Captura`, `3 SHA-384`, `4 Cifrado`, `5 SHA-512`, `6 Blake2`, `Firma`.

Receptor: `A Anti-repetición`, `B Firma`, `9 Blake2`, `10 Extracción`, `11 SHA-512`, `12 Descifrado`, `13 SHA-384`. Antes de ellos puede fallar `Formato`.

## Rutas (receptor, TCP 7878)
| Ruta | Cuerpo | Respuesta |
|---|---|---|
| `GET /llave-publica` | | `200 {"pem", "huella"}` |
| `POST /registro` | `{"pem"}` | `202`; una persona lo aprueba en el receptor |
| `POST /mensaje` | Paquete | `200` acuse correcto, `400` acuse con fallo, `403` rechazado, `413` muy grande, `507` sin espacio |

El receptor pregunta "¿Aceptar envío?" después de leer el encabezado y **antes de recibir los bloques**, y rechaza tras 60 s. Solo puede mostrar IP, huella declarada y tamaño, **sin verificar**, aparte el nombre del archivo va cifrado.

Los tiempos límite del cliente son por inactividad (más de 60 s para dar tiempo a aceptar), no por duración total.

## Red y receptor
El servidor no conoce la criptografía:
```rust
pub trait Manejador: Send + Sync {
    /// (PEM, huella) de la llave pública del receptor.
    fn llave_publica(&self) -> (String, String);
    /// Procesa el cuerpo de POST /mensaje, ya guardado en disco. Nunca hace panic.
    fn procesar(&self, cuerpo: &Path) -> Acuse;
}
```
El cliente tampoco: envía un archivo ya armado y devuelve el acuse.
```rust
impl Cliente {
    pub fn nuevo(proxy: Option<&str>) -> Result<Self, ErrorCanal>;
    pub fn obtener_llave(&self, destino: &str) -> Result<(String, String), ErrorCanal>;
    pub fn registrar(&self, destino: &str, pem: &str) -> Result<(), ErrorCanal>;
    pub fn enviar(&self, destino: &str, cuerpo: &Path) -> Result<Acuse, ErrorCanal>;
    // Igual que enviar, avisando (hechos, total) cada MiB y al terminar
    pub fn enviar_con_avance(&self, destino: &str, cuerpo: &Path, avisar: &mut dyn FnMut(u64, u64)) -> Result<Acuse, ErrorCanal>;
    // Emparejamiento (ver abajo)
    pub fn iniciar_emparejamiento(&self, destino: &str, mi_pem: &str) -> Result<EmparejamientoPendiente, ErrorCanal>;
    pub fn confirmar_emparejamiento(&self, destino: &str, pendiente: &EmparejamientoPendiente, firma: &[u8]) -> Result<(), ErrorCanal>;
}
pub fn obtener_mac(ip: Ipv4Addr) -> Option<String>; // Windows y macOS
```

## Criptografía (la usan emisor y receptor)
```rust
// hashes
pub fn sha384_hex(datos: impl Read) -> io::Result<String>;
pub fn sha512_hex(datos: impl Read) -> io::Result<String>;
pub fn blake2b_hex(datos: &[u8]) -> String;
pub fn coincide(esperado: &str, calculado: &str) -> bool; // tiempo constante
// camellia_gcm
pub fn cifrar(llave: &[u8; 32], prefijo: &[u8; 7], aad: &[u8], claro: impl Read, cifrado: impl Write) -> Result<(), ErrorCanal>;
pub fn descifrar(llave: &[u8; 32], prefijo: &[u8; 7], aad: &[u8], cifrado: impl Read, claro: impl Write) -> Result<(), ErrorCanal>;
// rsa_llaves
impl Identidad { pub fn cargar_o_generar(dir: &Path) -> Result<Self, ErrorCanal>; }
pub fn publica_a_pem(p: &RsaPublicKey) -> Result<String, ErrorCanal>;
pub fn publica_desde_pem(pem: &str) -> Result<RsaPublicKey, ErrorCanal>;
pub fn huella(p: &RsaPublicKey) -> String;
pub fn cifrar_oaep(p: &RsaPublicKey, datos: &[u8]) -> Result<Vec<u8>, ErrorCanal>;
pub fn descifrar_oaep(k: &RsaPrivateKey, datos: &[u8]) -> Result<Vec<u8>, ErrorCanal>;
pub fn firmar_pss(k: &RsaPrivateKey, datos: &[u8]) -> Result<Vec<u8>, ErrorCanal>;
pub fn verificar_pss(p: &RsaPublicKey, datos: &[u8], firma: &[u8]) -> Result<(), ErrorCanal>;
```
`ErrorCanal`: `Cripto`, `Formato`, `Red`, `Io` (cada una con su mensaje) y `Validacion { paso, motivo }`.

## Avisos hacia la interfaz
Los flujos reciben `avisar: &mut dyn FnMut(Avance)`, donde `Avance` es `Paso(Evento)` o `Bytes { hechos, total }`. El servidor manda `AvisoServidor` por un canal: `Solicitud`, `RegistroPendiente`, `Recibiendo`, `Emparejando`, `ConfirmarEmparejamiento` y `Error`. Las firmas completas están en el código.

La fecha del paquete se acepta con hasta 30 minutos de diferencia contra el momento en que empezó la recepción.

## Descubrimiento (UDP 7879)
- El receptor manda cada segundo, por broadcast: `{"app": "tsubakidrop/1", "nombre", "puerto", "huella"}`.
- El emisor descarta anuncios de más de 512 bytes o mal formados, limpia el nombre (sin caracteres de control, máximo 32) y quita los equipos con más de 4 s sin anunciarse.

## Emparejamiento (extra, sobre las rutas base)
1. `POST /emparejar/inicio` `{pem, compromiso}` → `{sesion, pem, nonce}`. `compromiso` = SHA-256 del nonce del emisor.
2. `POST /emparejar/revelar` `{sesion, nonce}`. El receptor comprueba el compromiso.
3. Código: SHA-256 de `lp(pem_emisor) lp(pem_receptor) lp(nonce_emisor) lp(nonce_receptor)`; primeros 4 bytes como u32 big-endian, módulo 1 000 000, con 6 dígitos.
4. El receptor lo muestra y el emisor lo teclea. La comparación es local.
5. `POST /emparejar/confirmar` `{sesion, firma}`, y la persona del receptor también confirma. `firma` es la del emisor sobre el mismo texto del paso 3.

Nonces de 32 bytes.

Respuestas y reglas:
- `compromiso` va en hexadecimal; los nonces y la firma, en base64.
- Las tres rutas responden `200` si todo va bien. `400` datos mal formados, `403` compromiso o firma que no coinciden, o la persona no confirmó, `404` sesión desconocida o vencida, `409` paso fuera de orden.
- El receptor guarda una sola sesión a la vez (una nueva reemplaza a la anterior), vence a los 5 minutos y cada paso se intenta una vez.
- Al revelar, el servidor avisa `Emparejando { ip, pem_emisor, codigo }`; al confirmar, `ConfirmarEmparejamiento { ip, pem_emisor, codigo, responder }`. Si la persona acepta, la interfaz del receptor aprueba `pem_emisor` en su registro de emisores.
- En el emisor, `EmparejamientoPendiente` no muestra el código: `codigo_coincide(tecleado)` lo compara, `texto_a_firmar()` da los bytes que se firman con `firmar_pss`, y los envíos se cifran con su `pem_receptor`.
