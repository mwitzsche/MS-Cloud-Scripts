# Taschenrechner in C#

Ein einfacher, aber leistungsfähiger Taschenrechner als Konsolenanwendung in C#.

## Funktionen

Der Taschenrechner unterstützt folgende Operationen:

- **Addition** (+): Addiert zwei Zahlen
- **Subtraktion** (-): Subtrahiert die zweite Zahl von der ersten
- **Multiplikation** (*): Multipliziert zwei Zahlen
- **Division** (/): Dividiert die erste Zahl durch die zweite
- **Modulo** (%): Berechnet den Rest einer Division
- **Potenz** (^): Berechnet die erste Zahl hoch die zweite Zahl
- **Quadratwurzel** (√): Berechnet die Quadratwurzel der ersten Zahl

## Voraussetzungen

- .NET 8.0 SDK oder höher

## Installation und Ausführung

1. Navigieren Sie zum Calculator-Verzeichnis:
   ```bash
   cd Calculator
   ```

2. Führen Sie das Programm aus:
   ```bash
   dotnet run
   ```

## Verwendung

1. Starten Sie das Programm
2. Geben Sie die erste Zahl ein
3. Wählen Sie eine Operation aus der Liste
4. Geben Sie die zweite Zahl ein (außer bei Quadratwurzel)
5. Das Ergebnis wird angezeigt
6. Sie können weitere Berechnungen durchführen oder das Programm beenden

## Beispiel

```
=================================
    Taschenrechner in C#
=================================

Erste Zahl eingeben: 10

Wählen Sie eine Operation:
  + : Addition
  - : Subtraktion
  * : Multiplikation
  / : Division
  % : Modulo
  ^ : Potenz
  √ : Quadratwurzel (nur erste Zahl)

Operation: +
Zweite Zahl eingeben: 5

=================================
Ergebnis: 15
=================================

Weitere Berechnung durchführen? (j/n): n

Vielen Dank für die Nutzung des Taschenrechners!
```

## Fehlerbehandlung

Das Programm behandelt folgende Fehler:

- Ungültige Zahleneingaben
- Division durch Null
- Modulo durch Null
- Quadratwurzel aus negativen Zahlen
- Ungültige Operationen
