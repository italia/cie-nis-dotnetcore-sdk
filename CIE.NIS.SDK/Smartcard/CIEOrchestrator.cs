using PCSC;
using PCSC.Exceptions;
using PCSC.Extensions;
using PCSC.Iso7816;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Security.Cryptography;

namespace CIE.NIS.SDK.Smartcard
{
    using Extensions;
    using Infrastructure;
    using Models;

    public static class CIEOrchestrator
    {
        private static readonly byte[] IAS_AID = { 0xA0, 0x00, 0x00, 0x00, 0x30, 0x80, 0x00, 0x00, 0x00, 0x09, 0x81, 0x60, 0x01 };
        private static readonly byte[] DF_CIE_AID = { 0xA0, 0x00, 0x00, 0x00, 0x00, 0x39 };

        /* Bytes requested by each READ BINARY. It is the size used by the official CIE middleware:
         * it fits a short APDU, so readers without extended length support can handle it. */
        private const int ReadChunkSize = 0x80;
        // Bit 8 of P1 selects the SFI addressing mode, so an offset has 15 bits
        private const int MaxReadOffset = 0x7FFF;
        private const int MaxAttempts = 3;
        /* Confirmed reading: blocks of 96 bytes, asked again starting 0, 16 or 32 bytes earlier,
         * so that no request is longer than those of the normal reading */
        private const int ConfirmedChunkSize = 0x60;
        private const int ConfirmedShift = 0x10;
        private const int ConfirmedShifts = 3;
        private const int MaxBlockReads = 9;
        private const int MaxChallenges = 3;
        private const int NisLength = 12;

        public static Nis ReadNIS(string reader)
        {
            using (var context = ContextFactory.Instance.Establish(SCardScope.System))
            using (var cardReader = new SCardReader(context))
            {
                return ReadNIS(cardReader, reader);
            }
        }

        internal static Nis ReadNIS(ISCardReader cardReader, string readerName)
        {
            using (var isoReader = new IsoReader(cardReader, readerName, SCardShareMode.Shared, SCardProtocol.Any, true))
            {
                /* The card is shared: without a transaction another program could select
                 * a different application between two of our commands */
                cardReader.BeginTransaction().ThrowIfNotSuccess();
                byte[] atr = null;
                try
                {
                    cardReader.Status(out _, out _, out _, out atr);
                    var nis = ReadNIS(isoReader);
                    nis.Atr = atr;
                    return nis;
                }
                catch (Exception ex) when (atr != null)
                {
                    // Errors may depend on the chip model
                    ex.Data["ATR"] = Convert.ToHexString(atr);
                    throw;
                }
                finally
                {
                    cardReader.EndTransaction(SCardReaderDisposition.Leave);
                }
            }
        }

        /* The files never change, so a verification that fails only sometimes means that some bytes
         * arrived wrong. Everything is read and verified again from the start, this time confirming
         * each block: a card that is not valid fails every time. */
        private static Nis ReadNIS(IIsoReader isoReader)
        {
            var attempts = new List<ReadingAttempt>();
            while (true)
            {
                var attempt = new ReadingAttempt { Confirmed = attempts.Count > 0 };
                attempts.Add(attempt);
                Exception error = null;
                var stopwatch = Stopwatch.StartNew();
                var isValid = false;
                try
                {
                    isValid = ReadAndVerify(isoReader, attempt);
                }
                // The errors of the reader and of the commands are already clear
                catch (Exception ex) when (!(ex is PCSCException) && !(ex is CIECardException))
                {
                    error = ex;
                    attempt.Error = ex.Message;
                }

                attempt.Milliseconds = stopwatch.ElapsedMilliseconds;

                if (!isValid && attempts.Count < MaxAttempts
                    && !(attempts.Count > 1 && attempt.Repeats(attempts[attempts.Count - 2])))
                    continue;

                var diagnostics = attempts.Count > 1 ? ReadingAttempt.Describe(attempts) : null;
                if (error != null)
                    throw new CIEVerificationException(error.Message, diagnostics, error);
                return new Nis
                {
                    Data = attempt.IdServizi,
                    IsValid = isValid,
                    InvalidReason = attempt.Error,
                    Diagnostics = diagnostics
                };
            }
        }

        private static bool ReadAndVerify(IIsoReader isoReader, ReadingAttempt attempt)
        {
            SelectCieApplication(isoReader);

            /* Card Identifier for low-security services: EF.ID_Servizi [EFID=1001 SFI=01] */
            attempt.IdServizi = ReadFile(isoReader, attempt, 0x1001, "EF.ID_Servizi", NisLength);
            /* SOD for Passive auth: EF.SOD [EFID=1006 SFI=06] */
            attempt.Sod = ReadFile(isoReader, attempt, 0x1006, "EF.SOD");
            /* Public Key for anti-cloning Internal auth protection: EF.Servizi_Int.Kpub [EFID=1005 SFI=05] */
            attempt.PublicKey = ReadFile(isoReader, attempt, 0x1005, "EF.Servizi_Int.Kpub");

            VerifyInternalAuthentication(isoReader, attempt.PublicKey);

            //Verify integrity of data and that the key used by the chip is the one signed in the SOD
            var ias = IASSod.Create(attempt.Sod);
            var isValid = ias.Verify(attempt.IdServizi, attempt.PublicKey);
            attempt.Error = ias.FailureReason;
            return isValid;
        }

        private static void SelectCieApplication(IIsoReader isoReader)
        {
            /* 00 A4 04 0C 0D A0000000308000000009816001 - Select IAS application.
             * Not all the chips used for the CIE have this AID (the official middleware selects the MF
             * on some of them), so a refusal is not an error by itself: DF_CIE is the one that matters. */
            var iasStatus = Transmit(isoReader, IsoCase.Case3Short, 0xA4, 0x04, 0x0C, IAS_AID).StatusWord;

            /* 00 A4 04 0C 06 A00000000039 - Select DF_CIE */
            var response = Transmit(isoReader, IsoCase.Case3Short, 0xA4, 0x04, 0x0C, DF_CIE_AID);
            if (!response.IsSuccess())
            {
                /* 00 A4 00 00 - Select MF. The official middleware does it in place of the IAS selection
                 * on NXP, Actalis and Bit4id chips */
                Transmit(isoReader, IsoCase.Case1, 0xA4, 0x00, 0x00, null);
                response = Transmit(isoReader, IsoCase.Case3Short, 0xA4, 0x04, 0x0C, DF_CIE_AID);
            }
            if (!response.IsSuccess())
                throw new CIECardException("SELECT DF_CIE", response.StatusWord,
                    $"the card is not a CIE or is not supported (SELECT IAS answered {iasStatus:X4})");
        }

        /// <param name="expectedLength">
        /// Length of the content, that is read up to the end of file. When it is 0 the file contains
        /// one ASN.1 structure: stop at its end and drop the padding that follows.
        /// </param>
        private static byte[] ReadFile(IIsoReader isoReader, ReadingAttempt attempt, int fileId, string name, int expectedLength = 0)
        {
            var id = new byte[] { (byte)(fileId >> 8), (byte)(fileId & 0xFF) };

            // Select by EFID, no response data
            var response = Transmit(isoReader, IsoCase.Case3Short, 0xA4, 0x02, 0x0C, id);
            // Refused: ask for the FCP template, as the official middleware does
            if (!response.IsSuccess())
                response = Transmit(isoReader, IsoCase.Case4Short, 0xA4, 0x02, 0x04, id);
            if (!response.IsSuccess())
                throw new CIECardException($"SELECT {name}", response.StatusWord);

            //Read in chunk
            var content = new List<byte>();
            var isAsn1 = expectedLength == 0;
            var shortRead = false;
            var chunkSize = attempt.Confirmed ? ConfirmedChunkSize : ReadChunkSize;
            var statusWord = response.StatusWord;
            while (true)
            {
                if (content.Count > MaxReadOffset)
                    throw new CIECardException($"READ {name}", statusWord, "file too large");

                /* Never ask for more bytes than the content has left: a request that goes beyond its end
                 * depends on how each chip and reader handle it */
                var le = content.Count < expectedLength
                    ? Math.Min(chunkSize, expectedLength - content.Count)
                    : chunkSize;

                byte[] data;
                (data, statusWord) = attempt.Confirmed
                    ? ReadConfirmedBlock(isoReader, attempt, content.Count, le)
                    : ReadBlock(isoReader, content.Count, le);

                /* 6B00: offset beyond the end of file, all the content has already been read.
                 * Some chips may use another status word: accept it only if the previous answer was
                 * shorter than requested or completed the content, because the file had already ended */
                if (content.Count > 0 && (statusWord == 0x6B00
                    || data.Length == 0 && (shortRead || content.Count == expectedLength)))
                    break;

                // 6282: end of file reached before reading Le bytes, data are valid
                var endOfFile = statusWord == 0x6282;
                if (statusWord != 0x9000 && !endOfFile)
                    throw new CIECardException($"READ {name}", statusWord);

                content.AddRange(data);
                shortRead = data.Length < le;
                if (data.Length == 0)
                    endOfFile = true;

                if (isAsn1 && TryGetAsn1Length(content, out expectedLength) && content.Count >= expectedLength)
                    return content.GetRange(0, expectedLength).ToArray();

                if (endOfFile)
                    break;
            }

            if (content.Count == 0)
                throw new CIECardException($"READ {name}", statusWord, "the file is empty");
            return content.ToArray();
        }

        private static (byte[] Data, int StatusWord) ReadBlock(IIsoReader isoReader, int offset, int le)
        {
            // READ BINARY. 6Cxx and 61xx are already handled by IsoReader
            var response = Transmit(isoReader, IsoCase.Case2Short, 0xB0, (byte)(offset >> 8), (byte)(offset & 0xFF), null, le);
            return (response.HasData ? response.GetData() : [], response.StatusWord);
        }

        /* Read a block until two answers agree. With some readers a wrong byte falls always in the same
         * positions of the answer: starting each time from a different offset, it hits different bytes of
         * the file, so two wrong answers do not agree. The signatures are verified afterwards in any case. */
        private static (byte[] Data, int StatusWord) ReadConfirmedBlock(IIsoReader isoReader, ReadingAttempt attempt, int offset, int le)
        {
            var answers = new List<(byte[] Data, int Shift)>();
            while (true)
            {
                var shift = Math.Min(offset, answers.Count % ConfirmedShifts * ConfirmedShift);
                var (data, statusWord) = ReadBlock(isoReader, offset - shift, le + shift);
                // End of file or error: there is nothing to compare
                if (answers.Count == 0 && data.Length == 0)
                    return (data, statusWord);

                data = data.AsSpan(Math.Min(shift, data.Length)).ToArray();
                // At the start of the file the offset cannot change
                var confirmed = answers.Exists(a => (a.Shift != shift || offset == 0) && a.Data.AsSpan().SequenceEqual(data));
                answers.Add((data, shift));
                if (confirmed)
                {
                    foreach (var answer in answers)
                        attempt.AddWrongAnswer(answer.Data, data, answer.Shift);
                    return (data, statusWord);
                }
                if (answers.Count == MaxBlockReads)
                {
                    attempt.UnconfirmedBlocks++;
                    return (data, statusWord);
                }
            }
        }

        private static bool TryGetAsn1Length(List<byte> content, out int length)
        {
            length = 0;
            // Tag (one byte in the files of the CIE) and definite length on 1, 2 or 3 bytes
            if (content.Count < 2)
                return false;
            var lengthBytes = content[1] < 0x80 ? 0 : content[1] - 0x80;
            if (content[1] == 0x80 || lengthBytes > 2 || content.Count < 2 + lengthBytes)
                return false;
            var size = lengthBytes == 0 ? content[1] : 0;
            for (var i = 0; i < lengthBytes; i++)
                size = size << 8 | content[2 + i];
            length = 2 + lengthBytes + size;
            return true;
        }

        private static void VerifyInternalAuthentication(IIsoReader isoReader, byte[] publicKey)
        {
            var pubKeyAsn1 = ASN1Tag.Parse(publicKey);

            /* Select Private Key for anti-cloning Internal auth protection
             * - SDO Servizi_Int.Kpriv [SDO ID=BF9003]
             * MSE (Manage Security Environment) SET, Authentication Template (AT). Inside data:
             * 80 01 02 = Algorithm Reference: RSA with PKCS#1 padding
             * 84 01 83 = Key Reference: Servizi_Int.Kpriv */
            var response = Transmit(isoReader, IsoCase.Case3Short, 0x22, 0x41, 0xA4,
                new byte[] { 0x80, 0x01, 0x02, 0x84, 0x01, 0x83 });
            if (!response.IsSuccess())
                throw new CIECardException("MSE SET Servizi_Int.Kpriv", response.StatusWord);

            // A wrong byte can arrive in the signature too: try again with a new challenge
            for (var i = 0; i < MaxChallenges; i++)
                if (VerifyChallenge(isoReader, pubKeyAsn1))
                    return;
            throw new Exception("Unable to verify challenge");
        }

        private static bool VerifyChallenge(IIsoReader isoReader, ASN1Tag pubKeyAsn1)
        {
            /* Generate random to perform sign and verify */
            var challenge = ByteArrayOperations.GenerateRandomByteArray(8);
            var response = Transmit(isoReader, IsoCase.Case4Short, 0x88, 0x00, 0x00, challenge);
            if (!response.IsSuccess())
                throw new CIECardException("INTERNAL AUTHENTICATE", response.StatusWord);
            if (!response.HasData)
                throw new CIECardException("INTERNAL AUTHENTICATE", response.StatusWord, "no signature returned");
            var signature = response.GetData();

            /* Verify challenge with public key */
            using (var rsa = RSA.Create())
            {
                var modulus = pubKeyAsn1.Child(0, 0x02).Data; // modulus. 02 Verify that result is a INTEGER
                var exp = pubKeyAsn1.Child(1, 0x02).Data; // exp. 02 Verify that result is a INTEGER
                // RawRSA and not PureVerify, that throws when the padding is wrong
                var block = rsa.RawRSA(signature, modulus, exp);
                return block[0] == 0 && block[1] == 1 && block.RemoveRsaPadding().AsSpan().SequenceEqual(challenge);
            }
        }

        private static Response Transmit(IIsoReader isoReader, IsoCase isoCase, byte ins, byte p1, byte p2, byte[] data, int le = 0)
        {
            var command = new CommandApdu(isoCase, isoReader.ActiveProtocol)
            {
                CLA = 0x00,
                INS = ins,
                P1 = p1,
                P2 = p2
            };
            if (data != null)
                command.Data = data;
            // Le = 0 asks for up to 256 bytes
            if (isoCase != IsoCase.Case1 && isoCase != IsoCase.Case3Short)
                command.Le = le;
            return isoReader.Transmit(command);
        }
    }
}
