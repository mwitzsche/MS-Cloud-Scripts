namespace Calculator;

class Program
{
    static void Main(string[] args)
    {
        Console.WriteLine("=================================");
        Console.WriteLine("    Taschenrechner in C#");
        Console.WriteLine("=================================");
        Console.WriteLine();

        bool continueCalculating = true;

        while (continueCalculating)
        {
            try
            {
                // Erste Zahl eingeben
                Console.Write("Erste Zahl eingeben: ");
                string? input1 = Console.ReadLine();
                if (!double.TryParse(input1, out double zahl1))
                {
                    Console.WriteLine("Fehler: Ungültige Eingabe!");
                    continue;
                }

                // Operation auswählen
                Console.WriteLine("\nWählen Sie eine Operation:");
                Console.WriteLine("  + : Addition");
                Console.WriteLine("  - : Subtraktion");
                Console.WriteLine("  * : Multiplikation");
                Console.WriteLine("  / : Division");
                Console.WriteLine("  % : Modulo");
                Console.WriteLine("  ^ : Potenz");
                Console.WriteLine("  √ : Quadratwurzel (nur erste Zahl)");
                Console.Write("\nOperation: ");
                string? operation = Console.ReadLine();

                double ergebnis = 0;
                bool operationValid = true;

                // Spezialfall: Quadratwurzel benötigt nur eine Zahl
                if (operation == "√")
                {
                    if (zahl1 < 0)
                    {
                        Console.WriteLine("Fehler: Quadratwurzel aus negativer Zahl nicht möglich!");
                        continue;
                    }
                    ergebnis = Math.Sqrt(zahl1);
                }
                else
                {
                    // Zweite Zahl eingeben
                    Console.Write("Zweite Zahl eingeben: ");
                    string? input2 = Console.ReadLine();
                    if (!double.TryParse(input2, out double zahl2))
                    {
                        Console.WriteLine("Fehler: Ungültige Eingabe!");
                        continue;
                    }

                    // Berechnung durchführen
                    switch (operation)
                    {
                        case "+":
                            ergebnis = zahl1 + zahl2;
                            break;
                        case "-":
                            ergebnis = zahl1 - zahl2;
                            break;
                        case "*":
                            ergebnis = zahl1 * zahl2;
                            break;
                        case "/":
                            if (zahl2 == 0)
                            {
                                Console.WriteLine("Fehler: Division durch Null ist nicht erlaubt!");
                                operationValid = false;
                            }
                            else
                            {
                                ergebnis = zahl1 / zahl2;
                            }
                            break;
                        case "%":
                            if (zahl2 == 0)
                            {
                                Console.WriteLine("Fehler: Modulo durch Null ist nicht erlaubt!");
                                operationValid = false;
                            }
                            else
                            {
                                ergebnis = zahl1 % zahl2;
                            }
                            break;
                        case "^":
                            ergebnis = Math.Pow(zahl1, zahl2);
                            break;
                        default:
                            Console.WriteLine("Fehler: Ungültige Operation!");
                            operationValid = false;
                            break;
                    }
                }

                // Ergebnis anzeigen
                if (operationValid)
                {
                    Console.WriteLine();
                    Console.WriteLine("=================================");
                    Console.WriteLine($"Ergebnis: {ergebnis}");
                    Console.WriteLine("=================================");
                    Console.WriteLine();
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Ein Fehler ist aufgetreten: {ex.Message}");
            }

            // Weitere Berechnung?
            Console.Write("\nWeitere Berechnung durchführen? (j/n): ");
            string? antwort = Console.ReadLine()?.ToLower();
            continueCalculating = (antwort == "j" || antwort == "ja");
            Console.WriteLine();
        }

        Console.WriteLine("Vielen Dank für die Nutzung des Taschenrechners!");
    }
}
