using CIE.NIS.SDK;
using CIE.NIS.SDK.Models;
using System;
using System.Collections.Generic;

namespace Test
{
    class Program
    {
        static void Main(string[] args)
        {
            Console.WriteLine("Example for reading and validate the NIS code from an Italian Electronic Identity Card (CIE)\n");            
            using (var pr = new SmartcardProcessor())
            {
                pr.OnException += ThrowException;
                pr.OnDataRead += ShowResult;
                pr.OnListenerStarted += ListenerStarted;
                pr.OnSmartcardInserted += CardInserted;
                pr.OnSmartcardRemoved += CardRemoved;
                pr.Start();                
                Console.WriteLine("Press any key to end program");
                Console.ReadLine();
                pr.Stop();
            }               
        }

        public static void ListenerStarted(object sender, string[] e)
        {
            foreach (var reader in e)
            {
                Console.WriteLine("Listener started for reader " + reader);
            }
            Console.WriteLine("Put your card on reader to acquire and verify NIS");
        }

        public static void CardInserted(object sender, string e)
        {
            Console.WriteLine("Smartcard connected to reader " + e);            
        }

        public static void CardRemoved(object sender, string e)
        {
            Console.WriteLine("Smartcard disconnected from reader " + e);
        }

        public static void ThrowException(object sender, Exception e)
        {
            Console.WriteLine(e.Message);
            if (e.Data["ATR"] != null)
                Console.WriteLine("Chip (ATR): " + e.Data["ATR"]);
        }

        public static void ShowResult(object sender, Nis e)
        {
            // Solo le ultime 3 cifre, così puoi mandarmi il log
            var code = e.Code.Length > 3 ? "***" + e.Code[^3..] : "***";
            Console.WriteLine(e.IsValid
                ? $"NIS {code} verified"
                : "NIS is not valid: " + e.InvalidReason);
            Console.WriteLine("Chip (ATR): " + Convert.ToHexString(e.Atr ?? []));
            if (e.Diagnostics != null)
                Console.WriteLine("Diagnostics: " + e.Diagnostics);
        }
    }
}
