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
