# Cómo contribuir a GuardrailAI

¡Gracias por querer ayudar! GuardrailAI es un proyecto open source pensado para principiantes, así que valoramos mucho las explicaciones claras.

## Pasos

1. Haz un fork del repositorio: https://github.com/ghost-2424/guardrail-ai
2. Crea una rama para tu cambio: `git checkout -b mi-mejora`
3. Haz tus cambios. **No añadas dependencias externas**: GuardrailAI usa solo la biblioteca estándar de Python.
4. Ejecuta las pruebas:

   ```bash
   python3 -m unittest discover -s tests -v
   python3 -m guardrail_ai demo
   ```

5. Si cambias la web (`docs/index.html`), comprueba que el escáner en vivo dé los mismos resultados que Python y que se vea bien en PC, tablet y teléfono.
6. Abre un Pull Request explicando qué cambiaste y por qué.

## Ideas para contribuir

- Nuevos detectores de datos personales o de claves de otros servicios.
- Más frases de prompt injection en español, inglés u otros idiomas.
- Mejores mensajes en español.
- Traducciones de la documentación.

## Reglas importantes

- **Nunca subas claves reales ni datos personales reales** en pruebas, ejemplos o issues. Usa valores inventados.
- Código sencillo y comentado cuando ayude a entender.
- Cada cambio importante debe incluir una prueba.

Al contribuir aceptas que tu aporte se publique bajo la licencia MIT.
