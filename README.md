# STP Root Bridge Attack

> 📚 **Asignatura:** Seguridad de Redes  
> 👨‍🏫 **Profesor:** Jonathan Rondón  
> 🏫 **Instituto Tecnológico de Las Américas (ITLA)**  
> 👤 **Autor:** Branyel Pérez

⚠️ **USO EXCLUSIVO EN ENTORNOS DE LABORATORIO CONTROLADOS.** El uso indebido de estas herramientas fuera de ambientes autorizados es ilegal y contrario a la ética profesional.

---

## Tabla de Contenidos

1. [Descripción del Ataque](#descripción-del-ataque)
2. [Topología de Red](#topología-de-red)
3. [Especificaciones Técnicas](#especificaciones-técnicas)
4. [Requisitos](#requisitos)
5. [Guía de Ejecución](#guía-de-ejecución)
6. [Verificación del Ataque](#verificación-del-ataque)
7. [Análisis Técnico](#análisis-técnico)

---

## Descripción del Ataque

El ataque **STP Root Bridge Takeover** explota el protocolo Spanning Tree Protocol (STP) para tomar control de la topología de capa 2.

### Objetivo
Inyectar paquetes BPDU (Bridge Protocol Data Unit) con **prioridad 0** (la más alta posible) para forzar a los switches de la red a elegir al equipo atacante como el nuevo **Root Bridge**.

### Resultado
- El switch legítimo pierde su rol de Root Bridge
- La red recalcula sus caminos dirigiendo tráfico hacia el atacante
- El atacante puede interceptar tráfico que normalmente no pasaría por su segmento

---

## Topología de Red

![Topología de Red](Topologia.png)

---

## Especificaciones Técnicas

### Direccionamiento

| Segmento | Red | Máscara |
|----------|-----|---------|
| LAN Sede A | 10.14.89.0/25 | 255.255.255.128 |
| LAN Sede B | 10.14.89.128/25 | 255.255.255.128 |
| VLAN 30 (RRHH) | 10.14.89.192/27 | 255.255.255.224 |
| VLAN 40 (Contabilidad) | 10.14.89.224/27 | 255.255.255.224 |
| Backbone Serial | 10.0.0.0/30, 10.0.0.4/30, 10.0.0.8/30 | 255.255.255.252 |

### Actores del Laboratorio

| Rol | Equipo | Dirección IP | Observaciones |
|-----|--------|--------------|---------------|
| Atacante | Kali Linux | 10.14.89.4 | eth0 → SW1 (e0/3), Modo Dynamic Desirable |
| Switch Víctima | SW1 | N/A | Root Bridge legítimo |

### Parámetros STP del Ataque

| Parámetro | Valor |
|-----------|-------|
| Bridge Priority | 0 (Máxima prioridad) |
| Root MAC | MAC falsificada estilo Cisco (00:00:0c:xx:xx:xx) |
| Hello Time | 2 segundos |
| Max Age | 20 segundos |
| Forward Delay | 15 segundos |

### Infraestructura

- **Switching Sede B:** SW2, SW3, SW4 conectados en triángulo
- **Protocolos L2:** EtherChannel + PVST+
- **Routing:** OSPF Área 0 entre R1, R2 y R3

---

## Requisitos

### Software
- Python 3.x
- Scapy

### Instalación de Dependencias
```bash
pip install scapy
```

### Permisos
- Privilegios de superusuario (root)

---

## Guía de Ejecución

### Paso 1: Identificar la Interfaz de Red
```bash
ip addr show
```

### Paso 2: Ejecutar el Ataque STP
```bash
sudo python3 STP_Attack.py -i eth0
```

### Parámetros del Script

| Parámetro | Descripción | Valor |
|-----------|-------------|-------|
| `-i`, `--interface` | Interfaz de red | **Requerido** |
| `--priority` | Prioridad del Bridge (0 = máxima) | 0 (default) |
| `--mac` | MAC manual para spoofing | Auto-generada |

### Ejemplo de Salida
```
==================================================
[*] ATAQUE STP INICIADO - ITLA LAB
[*] Target Interface: eth0
[*] Spoofed Root MAC: 00:00:0c:a1:b2:c3 (Cisco Style)
[*] Priority: 0 (Highest)
==================================================

.......
```

El script envía BPDUs cada 2 segundos (Hello Time estándar). Cada punto indica un paquete enviado.

---

## Verificación del Ataque

### En el Switch SW1
```
SW1# show spanning-tree vlan 10
```

### Resultado Esperado (Antes del Ataque)
```
VLAN0010
  Spanning tree enabled protocol ieee
  Root ID    Priority    32778
             Address     aabb.cc00.0100
             This bridge is the root

  Bridge ID  Priority    32778
             Address     aabb.cc00.0100
```

### Resultado Esperado (Después del Ataque)
```
VLAN0010
  Spanning tree enabled protocol ieee
  Root ID    Priority    0
             Address     0000.0ca1.b2c3    ← MAC del atacante
             Cost        19
             Port        5 (Ethernet0/3)

  Bridge ID  Priority    32778
             Address     aabb.cc00.0100
             This bridge is NOT the root    ← SW1 ya no es Root
```

---

## Análisis Técnico

### Elección del Root Bridge en STP

STP elige el Root Bridge basándose en:
1. **Menor Bridge Priority** (0 gana sobre cualquier otro valor)
2. En caso de empate, **menor MAC address**

Al enviar BPDUs con prioridad 0, el atacante automáticamente se convierte en el candidato más fuerte.

### Estructura del Paquete BPDU

```
IEEE 802.3 Frame
├── Destination MAC: 01:80:c2:00:00:00 (STP Multicast)
├── Source MAC: 00:00:0c:xx:xx:xx (Falsificada Cisco OUI)
│
└── LLC Header
    ├── DSAP: 0x42
    ├── SSAP: 0x42
    ├── Control: 0x03
    │
    └── STP BPDU
        ├── Protocol ID: 0x0000
        ├── Version: 0
        ├── BPDU Type: Configuration (0x00)
        ├── Root ID
        │   ├── Priority: 0        ← Máxima prioridad
        │   └── MAC: 00:00:0c:xx:xx:xx
        ├── Bridge ID
        │   ├── Priority: 0
        │   └── MAC: 00:00:0c:xx:xx:xx
        ├── Port ID: 0x8002
        ├── Message Age: 0
        ├── Max Age: 20
        ├── Hello Time: 2
        └── Forward Delay: 15
```

### Flujo del Ataque

```
┌─────────────┐                    ┌─────────────┐
│   Atacante  │ ── BPDU (Prio 0) ──│    SW1      │
│  (Kali)     │                    │ (Root Legít)│
└─────────────┘                    └─────────────┘
                                          │
                                    Recalcula STP
                                          │
                                          ▼
                                   ┌─────────────┐
                                   │  Atacante   │
                                   │  NUEVO ROOT │
                                   └─────────────┘
```

### Indicadores de Compromiso (IoC)

- Cambios inesperados en la topología STP
- Root Bridge con prioridad 0
- MAC del Root Bridge desconocida o con OUI Cisco falso
- Reconvergencia frecuente de STP
- Tráfico redirigido a puertos no esperados

---

## Evidencias del Laboratorio

### 1. Estado Inicial - Antes del Ataque
Switch SW1 es el Root Bridge legítimo de la topología.

![Antes del ataque](Antes%20del%20Ataque%20STP%20Root%20Bridge.png)

### 2. Ejecución del Ataque
Script inyectando BPDUs con prioridad 0 hacia los switches.

![Ejecutando el ataque](Ejecutando%20STP%20Root%20Bridge%20Attack.png)

### 3. Resultado - Después del Ataque
El atacante (Kali) es ahora el Root Bridge de la red.

![Después del ataque](Despues%20Ataque%20STP%20Root%20Bridge.png)

---

## Archivos del Repositorio

| Archivo | Descripción |
|---------|-------------|
| `STP_Attack.py` | Script de inyección de BPDUs maliciosos |
| `Topologia.png` | Diagrama de la topología de red |
| `Antes del Ataque STP Root Bridge.png` | SW1 como Root Bridge legítimo |
| `Ejecutando STP Root Bridge Attack.png` | Inyección de BPDUs |
| `Despues Ataque STP Root Bridge.png` | Atacante como nuevo Root |
| `README.md` | Documentación técnica |

---

## Contramedidas

| Mecanismo | Descripción |
|-----------|-------------|
| **BPDU Guard** | Deshabilita puertos que reciben BPDUs inesperados |
| **Root Guard** | Previene que puertos designados se conviertan en root |
| **PortFast** | Para puertos de acceso que no deben participar en STP |
| **BPDU Filter** | Filtra BPDUs en puertos específicos |

### Configuración Recomendada (Cisco)
```
interface range Ethernet0/1 - 3
 spanning-tree portfast
 spanning-tree bpduguard enable
 spanning-tree guard root
```

---

## Referencias

- IEEE 802.1D - Spanning Tree Protocol
- Documentación oficial de Scapy

---

## Video Demostración

🎬 [Ver ataque en acción en LinkedIn](https://www.linkedin.com/posts/branyel_cybersecurity-scapy-ethicalhacking-activity-7427841514501931008-K_Dr?utm_source=share&utm_medium=member_desktop&rcm=ACoAABsCOCgBmInY01B3o3CsMPOPTiELTAwgkbs)

---

## Autor

**Branyel Pérez**  
🔗 [LinkedIn](https://www.linkedin.com/in/branyel/)

---

**Disclaimer:** Este material es parte de un ejercicio académico supervisado. El autor no se responsabiliza por el uso indebido de este código.
