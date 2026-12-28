using System;

namespace CIE.NIS.SDK.Smartcard.Infrastructure
{
    using CryptoServices;
    using Extensions;

    public class IASSod
    {        
        private ASN1Tag SignedDataObject { get; set; }
        private ASN1Tag SignedData { get; set; }
        private ASN1Tag DSCertificate { get; set; }
        private ASN1Tag IssuerName { get; set; }
        private ASN1Tag SerialNumber { get; set; }
        private ASN1Tag SignatureAlgoritmIdentifier { get; set; }
        private ASN1Tag SignerMessageDigest { get; set; }
        private ASN1Tag Signature { get; set; }
        private string OIDDSMessageDigestSignAlgo { get; set; }
        private string OIDDSMessageDigestHashAlgo { get; set; }        
        /// <summary>Why <see cref="Verify"/> returned false.</summary>
        public string FailureReason { get; private set; }
        private IASSod(byte[] sod)
        {
            //Create asn1 structure of IAS sod object
            var asn1 = ASN1Tag.Parse(sod, true);
            //Take root element that represents all data signed 
            var root = asn1.Child(0);
            root.Child(0, 06).Verify(OID.ToByteArray(OID.OIDsignedData)); //06 Verify that result is a OBJECT IDENTIFIER
            //Struttura che negli altri elementi verrà firmata
            SignedDataObject = root.DeepChild(1, 0, 2);
            SignedDataObject.Child(0, 06).Verify(OID.ToByteArray(OID.OIDldsSecurityObject)); //06 Verify that result is a OBJECT IDENTIFIER
            /*GET SIGNED DATA THAT CONTAINS HASHED INFORMATION OF:
            - ID servizi
            - Seriale carta
            - Certificato utente
            - Chiave pubblica di internal authentication
            - Chiave pubblica di internal authentication per i servizi*/
            SignedData = SignedDataObject.DeepChild(1, 0).Child(0, 0x30); //0x30 Verify that result is a SEQUENCE
            //GET DOCUMENT SIGNER CERTIFICATE
            //This object can be parsed to X509Certificate2 class costrusctor
            DSCertificate = root.DeepChild(1, 0, 3).Child(0, 0x30); //0x30 Verify that result is a SEQUENCE            
            //GET SIGNER INFO
            var signerInfo = root.DeepChild(1, 0, 4).Child(0, 0x30); //0x30 Verify that result is a SEQUENCE
            /*GET INFORMATION OF ISSUER FROM SIGNER INFO
            La struttura dati contenuta si avvicina alla seguente:            
            0 SET (1 elem)
                0.0 SEQUENCE (2 elem)
                    0.0.0 OBJECT IDENTIFIER (2.5.4.3 commonName (X.520 DN component))
                    0.0.1 PrintableString (Italian Country Signer CA - TEST)
            1 SET (1 elem)
                1.0 SEQUENCE (2 elem)
                    1.0.0 OBJECT IDENTIFIER (2.5.4.11 organizationalUnitName (X.520 DN component))
                    1.0.1 PrintableString (National Electronic Center of State Police)
            2 SET (1 elem)
                2.0 SEQUENCE (2 elem)
                    2.0.0 OBJECT IDENTIFIER (2.5.4.10 organizationName (X.520 DN component))
                    2.0.1 PrintableString (Ministry of Interior)
            3 SET (1 elem)
                3.0 SEQUENCE (2 elem)
                    3.0.0 OBJECT IDENTIFIER (2.5.4.6 countryName (X.520 DN component))
                    3.0.1 PrintableString (IT)*/
            IssuerName = signerInfo.DeepChild(1).Child(0, 0x30); //0x30 Verify that result is a SEQUENCE            
            /*GET INFORMATION OF SIGNER CERTIFICATE SERIAL NUMBER FROM DS CERT
            La struttura dati contenuta si avvicina alla seguente:            
            0 INTEGER (value of serial number)*/
            SerialNumber = signerInfo.DeepChild(1).Child(1, 0x02); //02 Verify that result is a INTEGER            
            /*GET INFORMATION ABOUT SIGNER FROM DS CERT
            La struttura dati contenuta si avvicina alla seguente:            
            0 SEQUENCE (2 elem)
                0.0 OBJECT IDENTIFIER (1.2.840.113549.1.9.3 OIDcontentType)
                0.1 SET (1 elem)
                    0.1.0 OBJECT IDENTIFIER (2.23.136.1.1.1 Security)
            1 SEQUENCE (2 elem)
                1.0 OBJECT IDENTIFIER (1.2.840.113549.1.9.4 OIDmessageDigest)
                1.1 SET (1 elem)
                    1.1.0 OCTET STRING (F92C82AE7A944DCFFE4CCD0B6CAFA9D0134ED16EBEEFE6D9A44B641920F99BA9... (hash)) */
            SignatureAlgoritmIdentifier = signerInfo.Child(3, 0xA0); //0xA0 Verify that result is a CONTEXT_SPECIFIC
            //Verify data structure of SignerInfo object
            SignatureAlgoritmIdentifier.DeepChild(0, 0).Verify(OID.ToByteArray(OID.OIDcontentType)); //Verify that node 0.0 is a OIDcontentType Object identifier 
            SignatureAlgoritmIdentifier.DeepChild(0, 1, 0).Verify(OID.ToByteArray(OID.OIDldsSecurityObject)); //Verify that node 0.1.0 is a OIDldsSecurityObject Object identifier 
            SignatureAlgoritmIdentifier.DeepChild(1, 0).Verify(OID.ToByteArray(OID.OIDmessageDigest)); //Verify that node 1.0 is a OIDmessageDigest Object identifier 
            //Get message digest of Signer that is in the octect string object
            SignerMessageDigest = SignatureAlgoritmIdentifier.DeepChild(1, 1).Child(0, 04); //04 Verify that result is a OCTECT STRING
            //GET MESSAGE DIGEST SIGN ALGORYTM AND HASH ALGORYTM         
            OIDDSMessageDigestSignAlgo = OID.ToString(signerInfo.DeepChild(4).Child(0, 06).Data); //06 Verify that result is a OBJECT IDENTIFIER
            OIDDSMessageDigestHashAlgo = OID.ToString(signerInfo.DeepChild(2).Child(0, 06).Data); //06 Verify that result is a OBJECT IDENTIFIER
            //Verify Signed data hash algoritm
            //SignedData.Child(0, 02).Verify(new byte[] { 0 });
            SignedData.DeepChild(1).Child(0, 06).Verify(OID.Encode(OIDDSMessageDigestHashAlgo)); //Verify hash algoritm
            /*GET SIGNATURE
            La struttura dati contenuta si avvicina alla seguente: 
            0 OCTET STRING (42C600B32BD5EFF0A684F65BD4526872AD3D4EADA3017A6E836736340BCCDA7DB9622...)*/
            Signature = signerInfo.Child(5, 04); //04 Verify that result is a OCTECT STRING
        }
        public static IASSod Create(byte[] sod)
        {
            return new IASSod(sod);
        }
        /// <summary>
        /// Verifies the SOD signature and that both the NIS and the public key are the ones signed in it.
        /// The certificate that signs the SOD is NOT checked against the CSCA.
        /// </summary>
        /// <param name="nis">Content of EF.ID_Servizi</param>
        /// <param name="serviziIntKpub">Content of EF.Servizi_Int.Kpub, the key that verified the Internal Authentication</param>
        public bool Verify(byte[] nis, byte[] serviziIntKpub)
        {
            var digestAlgo = string.Empty;            
            switch (OIDDSMessageDigestHashAlgo)
            {
                case "2.16.840.1.101.3.4.2.1":
                    digestAlgo = "SHA256";
                    break;
                case "2.16.840.1.101.3.4.2.3":
                    digestAlgo = "SHA512";
                    break;
                default:
                    throw new Exception($"Hash algorithm not supported: {OIDDSMessageDigestHashAlgo}");
            }
            /*Get hashed data of
            - ID servizi
            - Seriale carta
            - Certificato utente
            - Chiave pubblica di internal authentication
            - Chiave pubblica di internal authentication per i servizi
            contained in SignedDataObject and calculate hash of hash*/
            var digestRecalculation = SignedDataObject.DeepChild(1, 0).Data.ToMessageDigest(digestAlgo);
            //Compare recalculation of hash with data contained in signer message digest object to verify equality            
            if (digestRecalculation.ToHexString() != SignerMessageDigest.Data.ToHexString())
                return Fail("SOD digest does not correspond to data");

            //Get Document Signer public key from SignedCert data           
            var dsPubKey = DSCertificate.DeepChild(0, 6, 1, 0);
            //Get modulus and exponent from Document Signer public key
            var dsModPubKey = dsPubKey.Child(0, 0x02).Data; // modulus. 0x02 Verify that result is a INTEGER
            var dsExpPubKey = dsPubKey.Child(1, 0x02).Data; // exp. 0x02 Verify that result is a INTEGER
            
            //Verify SOD sign using DS public key and sign algoritm
            using (var rsa = new RSAService(dsModPubKey, dsExpPubKey))
            {
                var isValidSod = false;
                switch (OIDDSMessageDigestSignAlgo)
                {
                    case "1.2.840.113549.1.1.5":
                        isValidSod = rsa.CheckSHA1withRSAEncryption(Signature.Data, SignatureAlgoritmIdentifier.MakeTag(0x31));
                        break;
                    case "1.2.840.113549.1.1.11":
                        isValidSod = rsa.CheckRSAEncryption(Signature.Data, SignatureAlgoritmIdentifier.MakeTag(0x31), "SHA256");
                        break;
                    case "1.2.840.113549.1.1.13":
                        isValidSod = rsa.CheckRSAEncryption(Signature.Data, SignatureAlgoritmIdentifier.MakeTag(0x31), "SHA512");
                        break;
                    case "1.2.840.113549.1.1.1": //rsaEncryption: the hash is the one declared by the signer info
                        isValidSod = rsa.CheckRSAEncryption(Signature.Data, SignatureAlgoritmIdentifier.MakeTag(0x31), digestAlgo);
                        break;
                    case "1.2.840.113549.1.1.10":
                        isValidSod = rsa.CheckRSASSAPSS(Signature.Data, SignatureAlgoritmIdentifier.MakeTag(0x31), digestAlgo);
                        break;
                    default:
                        throw new Exception($"Sign algorithm not supported: {OIDDSMessageDigestSignAlgo}");
                }
                if (!isValidSod)
                    throw new Exception("SOD sign wrong"); //SOD sign wrong
            }

            //Get issuer information from Document Signer certificate and compare it with data in IssuerName ASN1 tag
            var issuer = DSCertificate.DeepChild(0).Child(3, 0x30); //0x30 Verify that result is a SEQUENCE
            //Compare issuer information obtained from DS certificate with information stored directly in IssuerName tag 
            if (!SameName(issuer, IssuerName))
                return Fail("SOD issuer name does not correspond to the certificate");

            //Get serial number information from Document Signer certificate and compare it with data in SignerCertSerialNumber ASN1 tag  
            var serialNumber = DSCertificate.DeepChild(0).Child(1, 0x02); //02 Verify that result is a INTEGER
            if (serialNumber.Data.ToHexString() != SerialNumber.Data.ToHexString())
                return Fail("SOD serial number does not correspond to the certificate");

            //Get hashes of NIS and public key and verify them with the files stored in the card
            var dgsHash = SignedData.Child(2, 0x30); //0x30 Verify that result is a SEQUENCE
            var isValidNis = false;
            var isValidPublicKey = false; // stays false if the SOD has no hash for the key
            foreach (var dg in dgsHash.children ?? [])
            {
                /*
                0xa1 : IdServizi
                0xa2 : Seriale carta
                0xa3 : Certificato utente
                0xa4 : Chiave pubblica di Internal Authentication
                0xa5 : Chiave pubblica di Internal Authentication per i Servizi
                0x1b : Parametri DH
                */
                var oID = dg.Child(0, 02); //02 Verify that result is a INTEGER
                // Compared as a value: the INTEGER can be encoded as A1 or, in strict DER, as 00A1
                var dgNumber = oID.Data.ToHexString().TrimStart('0');
                if (dgNumber == "a1")
                {
                    //Get hashed NIS from DG
                    var hashedNis = dg.Child(1, 04).Data;  //04 Verify that result is a OCTECT STRING                    
                    //Calculate hash of file nis and compare it with the other in dg
                    if (hashedNis.ToHexString() == nis.ToMessageDigest(digestAlgo).ToHexString())
                        isValidNis = true;
                }
                else if (dgNumber == "a5")
                {
                    /* A clone can copy NIS and SOD of a real card but not its private key: if it uses
                     * its own key pair, the hash of the public key is not the signed one */
                    var hashedKey = dg.Child(1, 04).Data;  //04 Verify that result is a OCTECT STRING
                    if (hashedKey.ToHexString() == TrimToAsn1Length(serviziIntKpub).ToMessageDigest(digestAlgo).ToHexString())
                        isValidPublicKey = true;
                }
            }

            //TODO: Check that certificate is issued by https://csca-ita.interno.gov.it/index_ITA.htm (CSCA certificate)

            if (!isValidNis)
                return Fail("NIS hash does not correspond to the SOD");
            if (!isValidPublicKey)
                return Fail("Public key hash does not correspond to the SOD");
            return true;
        }
        private bool Fail(string reason)
        {
            FailureReason = reason;
            return false;
        }
        /* The same name can be written with different string types (PrintableString, UTF8String) in the
         * certificate and in the SOD: like the official middleware, compare the values and not the types */
        private static bool SameName(ASN1Tag name1, ASN1Tag name2)
        {
            if (name1.children == null || name2.children == null)
                return name1.Data.ToHexString() == name2.Data.ToHexString();
            if (name1.children.Count != name2.children.Count)
                return false;
            for (var i = 0; i < name1.children.Count; i++)
                if (!SameName(name1.children[i], name2.children[i]))
                    return false;
            return true;
        }

        /* The hash covers only the ASN1 structure: the file can be longer,
         * so the official SDKs and middleware discard the bytes that follow it */
        private static byte[] TrimToAsn1Length(byte[] file)
        {
            var length = ASN1Tag.ParseLength(file);
            if (length <= 0 || length > file.Length)
                throw new Exception("Public key length not valid");
            return file.Left(length);
        }
    }
}
