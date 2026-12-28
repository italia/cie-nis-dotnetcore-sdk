# cie-nis-dotnetcore-sdk

.NET SDK for reading and verifying the NIS (*Numero Identificativo Servizi*) of an Italian Electronic Identity Card (CIE) with a PC/SC smart card reader.

It works completely offline, does not require the card PIN and can be used on Windows, Linux and macOS.

> [!WARNING]
> The SDK does **not** check that the card data were signed by the Italian Ministry of the Interior. Read [Security](#security) before using the NIS to grant access to anything.

## Requirements

* [.NET 10 SDK](https://dotnet.microsoft.com/download)
* A PC/SC smart card reader that supports the CIE
* On Linux, the PC/SC service and the reader driver. On Debian and Ubuntu:

  ```
  sudo apt install pcscd libccid
  ```

The NuGet dependencies ([PCSC](https://www.nuget.org/packages/PCSC) and [PCSC.Iso7816](https://www.nuget.org/packages/PCSC.Iso7816)) are restored automatically by the build.

## Quick start

```
git clone https://github.com/italia/cie-nis-dotnetcore-sdk.git
cd cie-nis-dotnetcore-sdk
dotnet run --project Test
```

Wait for the "Listener started" message, then put the card on the reader:

```
Listener started for reader <reader name>
Put your card on reader to acquire and verify NIS
Press any key to end program
Smartcard connected to reader <reader name>
NIS <12 digits> verified
Chip (ATR): <chip model>
Smartcard disconnected from reader <reader name>
```

A card that is already on the reader when the program starts is not read: remove it and put it back. Press Enter to end the program.

## Usage

Add a reference to the SDK project:

```
dotnet add <your project> reference CIE.NIS.SDK/CIE.NIS.SDK.csproj
```

Create a `SmartcardProcessor`, subscribe to its events and start it:

```csharp
using CIE.NIS.SDK;
using System;

using var processor = new SmartcardProcessor();

processor.OnListenerStarted += (sender, readers) =>
    Console.WriteLine("Listening on " + string.Join(", ", readers));

processor.OnDataRead += (sender, nis) =>
{
    // Always check IsValid: Code is filled in also when the verification fails
    if (nis.IsValid)
        Console.WriteLine($"NIS {nis.Code} verified");
    else
        Console.WriteLine("NIS is not valid: " + nis.InvalidReason);
};

processor.OnException += (sender, ex) =>
    Console.WriteLine("Error: " + ex.Message);

processor.Start();
Console.WriteLine("Press Enter to end the program");
Console.ReadLine();
processor.Stop();
```

A complete example is in [Test/Program.cs](Test/Program.cs).

### Events

| Event | Argument | Raised when |
|---|---|---|
| `OnListenerStarted` | `string[]` | The listener has started; contains the names of the readers |
| `OnListenerStopped` | `string[]` | The listener has stopped; contains the names of the readers |
| `OnSmartcardInserted` | `string` | A card is put on the reader with this name |
| `OnSmartcardRemoved` | `string` | A card is removed from the reader with this name |
| `OnDataRead` | `Nis` | The card has been read; check `IsValid` |
| `OnException` | `Exception` | An error occurred |

The card and reader events are raised on a background thread: in a desktop application, switch to the UI thread before updating the interface.

### The `Nis` object

| Property | Type | Content |
|---|---|---|
| `IsValid` | `bool` | `true` only if all the checks listed in [Security](#security) succeeded |
| `Code` | `string` | The NIS as text |
| `Data` | `byte[]` | The NIS as read from the card |
| `InvalidReason` | `string` | Why the NIS is not valid, otherwise `null` |
| `Diagnostics` | `string` | Details of each reading when more than one was needed, otherwise `null`. It does not contain the NIS |
| `Atr` | `byte[]` | Answer To Reset: identifies the chip model, not the card holder |

### Errors

| Exception | Meaning |
|---|---|
| `CIECardException` | The card refused a command or is not a CIE. `Operation` is the step that failed, `StatusWord` the code returned by the card |
| `CIEVerificationException` | The card was read, but its content or its answer to the challenge could not be verified. `Diagnostics` describes each reading |
| Exceptions of the PCSC library | Problems with the reader or with the connection to the card |

* When available, the ATR of the card is in `ex.Data["ATR"]`, as a hexadecimal string.
* Without an `OnException` handler, `Start` and `Stop` throw the original exception. Errors that occur while a card is being read are written to `System.Diagnostics.Trace`.
* If a reader is unplugged, call `Stop` and then `Start` to resume.

### Reading without events

If you already know the reader name and a card is on it, you can read it directly. In this case errors are thrown:

```csharp
using CIE.NIS.SDK.Smartcard;

var nis = CIEOrchestrator.ReadNIS("<reader name>");
```

## Security

`IsValid` is `true` only if:

1. the chip signs a random challenge with the private key that matches the public key read from the card (*Internal Authentication*);
2. the signature of the SOD, the signed object stored in the card, is correct for the certificate it contains;
3. the hash of the NIS matches the one in the SOD;
4. the hash of the public key matches the one in the SOD.

These checks reject altered data, and clones that copy the NIS and the SOD of a real card but use their own key.

### Known limitations

* **The issuer is not verified.** The certificate that signs the SOD is not checked against the [CSCA of the Ministry of the Interior](https://csca-ita.interno.gov.it/index_ITA.htm), so that the SDK can work offline without managing certificates. Someone who builds a whole SOD, with any NIS, their own key and a made-up certificate, still gets `IsValid = true`. The expiry and revocation of the certificate are not checked either.
* **The holder is not verified.** The NIS is read without a PIN: a valid result says nothing about who is holding the card.

If your use case needs proof that the card is authentic, add the verification of the certificate chain or combine the NIS with other checks.

## Reading errors

Some combinations of card and reader occasionally return wrong bytes. When a verification fails, the SDK reads the card again up to two more times, comparing repeated answers for each block of data. No check is relaxed: only a reading that passes all of them is valid.

If `Diagnostics` is often filled in, keep the card still on the reader and try a different reader or driver. When you report a problem, include the error message, the ATR and `Diagnostics`, but **never the NIS**.

## Build and test

```
dotnet build CIE.sln -c Release
dotnet test CIE.sln
```

The automated tests use made-up data and a simulated card, so they need neither a reader nor a CIE.

| Folder | Content |
|---|---|
| `CIE.NIS.SDK` | The library |
| `CIE.NIS.SDK.Tests` | Automated tests |
| `Test` | Console example |

To publish the example for a computer without .NET installed, choose its [runtime identifier](https://learn.microsoft.com/dotnet/core/rid-catalog):

```
dotnet publish Test -c Release -r win-x64 --self-contained
```

## Upgrading from the .NET Core 2.2 version

* The projects now target .NET 10.
* `OnDataRead` receives a `Nis` object instead of a `string`. Replace the `e != null` check with `e.IsValid`: the object is not `null` when the NIS is not valid.
* `OnListenerStarted` and `OnListenerStopped` receive a `string[]` instead of a `List<string>`.
* `CIEOrchestrator` is now static and `ReadNIS` returns a `Nis` object instead of a `byte[]`.
* `IASSod.Verify` also requires the public key read from the card.

## License

Released under the [BSD 3-Clause License](LICENSE).
