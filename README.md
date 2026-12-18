# WordPress Admin Security Monitor

Monitor para servidores Linux que descubre instalaciones de WordPress y avisa por correo cuando cambian sus administradores. Consulta las bases de datos en modo de lectura y conserva una línea base local. Detecta altas, bajas, cambios de usuario y correo y cambios de superadministradores en instalaciones multisitio.

También detecta plugins nuevos, activos o inactivos, mediante la cabecera de sus archivos PHP en `wp-content/plugins`. El aviso incluye la ruta relativa del archivo principal. Al actualizar desde una versión anterior, la primera ejecución guarda la lista de plugins existente sin generar avisos por esos plugins. Los cambios de administradores siguen vigilándose durante esa ejecución.

## Requisitos

- Linux con systemd, Python 3, flock y cliente MariaDB o MySQL.
- Acceso de root para leer los archivos de configuración de WordPress y gestionar el servicio.
- Un servidor SMTP con autenticación y TLS. El puerto 465 utiliza TLS implícito y el resto usa STARTTLS.
- Acceso a las bases de datos con las credenciales presentes en cada `wp-config.php`. Las configuraciones dinámicas que no expresan las credenciales como cadenas literales pueden fallar y deben revisarse en el registro.

## Instalación

Copie esta carpeta al servidor de destino y ejecute en ella:

```bash
sudo bash install.sh
```

El instalador solicita la ruta donde buscar WordPress, el destinatario y los datos SMTP. La contraseña se introduce sin mostrarla. Crea la línea base inicial y activa un temporizador cada tres horas. Las cuentas presentes en la primera ejecución se consideran la línea base y no generan alertas. Revise que sean legítimas antes de confiar en ella.

En una instalación existente se conservan los archivos de configuración y el estado. Revise el temporizador si se había personalizado, pues el instalador lo actualiza.

## Comprobación

```bash
sudo python3 /opt/wp-admin-monitor/wp_admin_monitor.py status
sudo python3 /opt/wp-admin-monitor/wp_admin_monitor.py log
sudo systemctl list-timers --all wp-admin-monitor.timer
sudo python3 /opt/wp-admin-monitor/wp_admin_monitor.py test-email
```

El último comando envía un correo de prueba. Para ejecutar un escaneo manual sin solaparlo con el temporizador:

```bash
sudo systemctl start wp-admin-monitor.service
```

La configuración está en `/opt/wp-admin-monitor/config.json` y `/etc/wp-admin-monitor/smtp.conf`. El estado está en `/var/lib/wp-admin-monitor/state.json` y el registro en `/var/log/wp-admin-monitor.log`. Los datos SMTP y el estado contienen información sensible y no deben publicarse. El sistema utiliza la zona horaria del servidor.

El monitor comprueba el estado en el momento del escaneo. Una cuenta creada y eliminada entre dos escaneos puede pasar inadvertida. La frecuencia se ajusta en el archivo systemd del temporizador. El monitor no elimina usuarios ni analiza archivos maliciosos. En instalaciones duplicadas o copias dentro de la ruta buscada pueden aparecer varios resultados para una misma base de datos. Se recomienda revisar periódicamente los errores y la lista de sitios detectados.

La detección de plugins cubre la ruta estándar `wp-content/plugins`. Las rutas de contenido personalizadas, los mu-plugins y los plugins instalados y eliminados entre escaneos quedan fuera de esta comprobación. Cambiar la ruta del archivo principal de un plugin puede generar un aviso como nueva instalación.

## Monitor de archivos opcional

Para instalar o actualizar los dos monitores en Plesk, ejecute `sudo bash install.sh --files`. Sin esa opción solo se instala o actualiza el de WordPress. Escriba los destinatarios separados por comas. La IP que aparecerá debajo del nombre del servidor se guarda en `/etc/wp-admin-monitor/server-ip`. Revísela si cambia de servidor.

El monitor de archivos usa el mismo SMTP. La primera ejecución crea la referencia en `/var/lib/file-security-monitor/state.sqlite3`. Las siguientes comparan archivos cada tres horas, a partir de las 00:15, con prioridad baja de CPU y disco. El límite de memoria de 256 MiB es flexible. Puede consultar el registro con `sudo journalctl -u file-security-monitor.service`.

La ruta web predeterminada de este segundo monitor es `/var/www/vhosts`, independiente del directorio de búsqueda de WordPress. También revisa las carpetas cron de /etc, /etc/systemd/system y /usr/local/bin y sbin. Para cambiar el conjunto completo defina `WP_FILE_MONITOR_ROOTS` en la unidad de systemd con rutas separadas por dos puntos antes de crear la referencia.

### Qué genera avisos

- Archivos nuevos o modificados de PHP, scripts y configuraciones seleccionadas. Comprueba SHA-256 incluso si se conservaron el tamaño y la fecha. Las actualizaciones de plugins solo se silencian para archivos ordinarios que coinciden con la suma oficial al cambiar la versión. La consulta a WordPress.org transmite el identificador y la versión del plugin.
- Imágenes nuevas o con metadatos modificados en uploads y cache cuando se detectan patrones de PHP sospechosos al principio o al final.
- Errores de lectura o de ejecución. Si el envío de una alerta falla, el monitor de archivos revierte la transacción para volver a intentarlo.

### Filtros para cambios rutinarios

Solo se aplican a modificaciones de archivos existentes en las rutas previstas y con el plugin presente. En wflogs se reconoce la cabecera protegida de config-livewaf.php, config-synced.php, config-transient.php y attack-data.php. En rules.php se comprueba la estructura del PHP generado sin ejecutarlo, con un máximo de 2 MiB y al menos 500 reglas distintas. En WP Super Cache se comprueban el nombre meta-wp-cache con 32 dígitos hexadecimales, la cabecera de salida y los metadatos JSON de hasta 64 KiB sin etiquetas PHP adicionales. El registro recoge el número de cambios filtrados.

Estos filtros reconocen formatos. No autentican al autor ni detectan todos los cambios de contenido dentro de una regla válida. Los archivos desconocidos siguen generando avisos. Un aviso requiere revisión y por sí solo no confirma una intrusión.

El monitor omite enlaces simbólicos, algunas carpetas de desarrollo y la papelera. No avisa de eliminaciones ni garantiza detectar archivos transitorios entre escaneos. Revise la línea base inicial por separado. Ejecute `python3 -m unittest -v` para probar los filtros en carpetas temporales sin enviar correo.

### Drupal y WeSecur

En Drupal se reconoce por SHA-256 el archivo de protección .htaccess conocido en directorios de caché Twig de sites/default. Para PHP compilado se exige una ruta de caché válida y una suma aprobada en ese directorio. Un cambio de plantilla o compilador puede requerir una nueva revisión.

Para WeSecur se comprueban las modificaciones de los dos registros de auditoría e intentos de acceso, la presencia del plugin, la cabecera de salida y las entradas JSON. Se rechazan etiquetas PHP adicionales. Este filtro clasifica la escritura del registro y no evalúa los intentos de acceso.

El archivo opcional verified-files.json junto al estado SQLite contiene un objeto JSON con rutas absolutas como claves y listas de SHA-256 revisados como valores. Para Twig la clave es el directorio compilado. Para una línea antigua de auditoría con JSON inválido es el archivo de registro y la suma incluye el salto de línea. Cada suma de línea solo se admite una vez por lectura. Mantenga este archivo en el servidor con permisos 0600 y propietario root. No apruebe automáticamente las sumas detectadas.
