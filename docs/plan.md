# tsubakiDrop: plan

Envío cifrado de mensajes y archivos entre dos equipos de la misma red local, al estilo AirDrop. Proyecto final de Seguridad en Sistemas de Cómputo, en Rust.

## Roles
| Rol | Responsabilidad |
|---|---|
| Encargado de emisor | Hashes, Camellia-GCM, llaves RSA, flujo de envío y sus pantallas |
| Encargado de receptor | Validaciones, borrado, firma, anti-repetición, acuse y sus pantallas |
| Encargado de red | Servidor, cliente, MAC, descubrimiento, emparejamiento y pruebas de fallos |

Los tres deben entender todo el sistema, porque la defensa es individual.

## Flujo
1. El receptor enciende su servidor y se anuncia en la red local.
2. El emisor lo elige de la lista (o escribe su IP), obtiene su MAC y su llave pública.
3. Registro del emisor en el receptor (con código de emparejamiento como extra).
4. El emisor calcula SHA-384 del contenido, cifra con Camellia-256-GCM, cifra la llave con RSA, calcula SHA-512 del cifrado y Blake2 de la llave cifrada, y firma.
5. El receptor acepta o rechaza el envío.
6. El receptor valida en orden. Si algo falla, avisa y borra.
7. El receptor responde con un acuse firmado.

## Archivos grandes
Debe funcionar con archivos de 1 a 2 GB: todo se procesa por bloques, sin cargar el archivo en memoria. El receptor borra el archivo cifrado cuando termina de descifrarlo, y si algo falla, borra también lo descifrado.

## Extras que no pertenecen a la rúbrica
| Extra | Qué evita |
|---|---|
| Etiqueta GCM | Cambios en el cifrado aunque se recalculen los hashes |
| Firma RSA-PSS | Alterar datos y recalcular sus hashes |
| Anti-repetición | Reenviar un mensaje capturado |
| Código de emparejamiento | Que un intermediario cambie las llaves |
| Acuse firmado | Que se falsifique la respuesta del receptor |

El **modo defensa** del receptor, apagado, omite firma y anti-repetición para ver fallar cada validación de la rúbrica por separado.

## Demo
1. Descubrimiento y registro.
2. Envío con Wireshark abierto.
3. Defensa apagada, con Burp Suite: alterar la llave cifrada, el cifrado y el SHA-384.
4. Alterar el cifrado y recalcular su SHA-512: lo detiene GCM.
5. Defensa encendida: recalcular hashes y reenviar un mensaje.
6. Envío de un archivo de 1 a 2 GB, sin proxy. Las pruebas con Burp se hacen con archivos chicos.