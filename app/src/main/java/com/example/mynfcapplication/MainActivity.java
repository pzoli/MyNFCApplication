package com.example.mynfcapplication;

import android.net.Uri;
import android.nfc.NdefMessage;
import android.nfc.NdefRecord;
import android.nfc.NfcAdapter;
import android.nfc.Tag;
import android.nfc.tech.IsoDep;
import android.nfc.tech.MifareClassic;
import android.nfc.tech.Ndef;
import android.os.Bundle;
import android.util.Log;
import android.widget.TextView;

import androidx.appcompat.app.AppCompatActivity;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

public class MainActivity extends AppCompatActivity implements NfcAdapter.ReaderCallback {

    private NfcAdapter nfcAdapter;
    private TextView textViewStatus;

    final static byte[][] commonKeys = {
            MifareClassic.KEY_DEFAULT,                          // FF FF FF FF FF FF
            MifareClassic.KEY_NFC_FORUM,                        // D3 F7 D3 F7 D3 F7
            MifareClassic.KEY_MIFARE_APPLICATION_DIRECTORY,     // A0 A1 A2 A3 A4 A5
            new byte[]{(byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00},
            new byte[]{(byte) 0x1A, (byte) 0x2B, (byte) 0x3C, (byte) 0x4D, (byte) 0x5E, (byte) 0x6F}
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);
        textViewStatus = findViewById(R.id.textViewStatus);
        nfcAdapter = NfcAdapter.getDefaultAdapter(this);
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (nfcAdapter != null) {
            // Reader mode bekapcsolása. Csak ISO-DEP (kártyák) érdekelnek minket.
            Bundle options = new Bundle();
            int flags = NfcAdapter.FLAG_READER_NFC_A |
                    NfcAdapter.FLAG_READER_NFC_B |
                    NfcAdapter.FLAG_READER_NFC_F |
                    NfcAdapter.FLAG_READER_NFC_V |
                    NfcAdapter.FLAG_READER_NO_PLATFORM_SOUNDS;
            nfcAdapter.enableReaderMode(this, this, flags, options);
        }
    }

    @Override
    protected void onPause() {
        super.onPause();
        if (nfcAdapter != null) {
            nfcAdapter.disableReaderMode(this);
        }
    }

    @Override
    public void onTagDiscovered(Tag tag) {
        // Ez a metódus fut le, amikor odaérinted az igazolványt!
        Log.d("NFC", "Kártya észlelve: " + tag.toString());
        byte[] uid = tag.getId();

        // 2. Alakítsuk át olvasható Hexadecimális formátumba (pl. A1:B2:C3:D4)
        final String hexUid = bytesToHex(uid);

        Log.d("NFC", "Mifare kártya UID: " + hexUid);

        getNDef(tag);

        // Megjelenítés a kijelzőn (UI szálon)
        runOnUiThread(() -> {
            textViewStatus.setText("Kártya UID: " + hexUid);
        });
    }

    private void getNDef(Tag tag) {
        Ndef ndef = Ndef.get(tag);
        if (ndef != null) {
            try {
                ndef.connect();
                NdefMessage ndefMessage = ndef.getNdefMessage();
                if (ndefMessage != null) {
                    // Végigmegyünk a rekordokon (egy üzenetben több is lehet)
                    for (NdefRecord record : ndefMessage.getRecords()) {
                        String payload = new String(record.getPayload());
                        Log.i("NFC", "NDEF Tartalom: " + payload);

                        short tnf = record.getTnf();
                        String type = new String(record.getType(), StandardCharsets.US_ASCII);
                        String text = "";
                        if (tnf == NdefRecord.TNF_WELL_KNOWN) {
                            Log.i("NFC", "Well known type: " + type);
                            if (type.equals("T")) {
                                text = parseTextRecord(record);
                            } else if (type.equals("U")) {
                                Uri uri = record.toUri();
                                text = uri.toString();
                            }
                        } else if (tnf == NdefRecord.TNF_MIME_MEDIA && type.equals("text/vcard")) {
                            Log.i("NFC", "VCard type");
                            text = new String(record.getPayload());
                        }

                        Log.i("NFC", "Parsed Text:" + text);
                    }
                }
                ndef.close();
            } catch (Exception e) {
                Log.e("NFC", "Hiba az NDEF olvasásakor", e);
            }
        }
    }

    private void getSzemelyiData(Tag tag) {
        IsoDep isoDep = IsoDep.get(tag);
        if (isoDep != null) {
            try {
                isoDep.connect();

                // Példa: Küldünk egy SELECT APDU parancsot (pl. az eSzemélyi AID-jét)
                // Figyelem: A PACE és CAN kód nélkül az adatok még titkosítottak!
                byte[] command = {(byte) 0x00, (byte) 0xA4, (byte) 0x04, (byte) 0x00, (byte) 0x07,
                        (byte) 0xA0, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x00, (byte) 0x01};

                byte[] response = isoDep.transceive(command);
                Log.d("NFC", "Válasz a kártyától: " + bytesToHex(response));

                isoDep.close();
            } catch (Exception e) {
                Log.e("NFC", "Hiba az olvasás során", e);
            }
        }
    }

    private void getMiFareData(Tag tag) throws IOException {
        MifareClassic mifare = MifareClassic.get(tag);
        if (mifare != null) {
            try {
                mifare.connect();

                int type = mifare.getType(); // Classic, Plus, Pro, stb.
                int size = mifare.getSize();
                Log.d("NFC", "Kártya típusa: " + type + ", Mérete: " + size + " byte");

                int sectorCount = mifare.getSectorCount();
                for (int i = 0; i < sectorCount; i++) {
                    boolean success = false;

                    // Megpróbáljuk mindegyik kulccsal a hitelesítést
                    for (byte[] key : commonKeys) {
                        if (mifare.authenticateSectorWithKeyA(i, key)) {
                            int blockIndex = mifare.sectorToBlock(i);
                            byte[] data = mifare.readBlock(blockIndex);

                            Log.i("NFC", "Siker! Szektor " + i + " feloldva Kulccsal: " + bytesToHex(key));
                            Log.i("NFC", "Tartalom (Blokk " + blockIndex + "): " + bytesToHex(data));

                            success = true;
                            break; // Ha sikerült, nem próbáljuk a többi kulcsot ebben a szektorban
                        }
                    }

                    if (!success) {
                        Log.w("NFC", "Szektor " + i + ": Nem sikerült a hitelesítés egyetlen ismert kulccsal sem.");
                    }
                }
                mifare.close();
            } catch (IOException e) {
                Log.e("NFC", "Hiba a Mifare kapcsolódáskor", e);
            }
        }

    }

    // Segédmetódus a válasz megjelenítéséhez
    private String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) {
            sb.append(String.format("%02X", b));
        }
        return sb.toString();
    }

    private String parseTextRecord(NdefRecord record) {
        byte[] payload = record.getPayload();
        int languageCodeLength = payload[0] & 0x3F;
        return new String(payload, languageCodeLength + 1, payload.length - languageCodeLength - 1);
    }
}