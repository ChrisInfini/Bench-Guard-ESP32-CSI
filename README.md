# Bench Guard

Experimental Wi-Fi CSI workbench tamper detector using an ESP32 sender and ESP32-S3 receiver. The receiver runs a KNN model and can send Blynk events over HTTPS.

## Project layout

- `sender/` contains the ESP-NOW CSI sender adapted from Espressif's ESP-CSI example.
- `receiver/` contains standalone ESP-IDF receiver firmware and the exported all-object model.
- `desktop/` contains the computer-based bridge and model for use with the original serial CSI receiver.

## Standalone setup

Install ESP-IDF 5.5 and open its terminal. Configure the router's 2.4 GHz network to channel 11 to match the sender. The receiver's CSI format and sender MAC must match the model and firmware settings.

From `sender`, run `idf.py set-target esp32`, then `idf.py build` and `idf.py -p COM3 flash`. Check your actual sender port first.

From `receiver`, run `idf.py set-target esp32s3` and `idf.py menuconfig`. Under **Bench Guard**, enter your Wi-Fi credentials and Blynk device token. Set the cloud host if your Blynk account uses a regional host. Configure the `bench_tamper` event and push notifications in Blynk Console.

Run `idf.py build`, then `idf.py -p COM12 flash monitor` using the receiver port. Once flashed, the receiver can run from USB power. Keep the sender powered. The monitor is optional.

## Limitations

The model was trained for one fixed table layout. It can miss removals, misidentify objects and generate false alerts. It requires two safe windows to arm and two matching alert windows to send an event. The standalone firmware has not been successfully compiled or tested on hardware in the development session. Verify it before relying on it in a demonstration.

The Wi-Fi password and Blynk token are stored in the local SDK configuration and firmware image. Keep those files private. The Git ignore rules exclude generated configurations and binaries.

## Attribution

The sender is derived from Espressif's ESP-CSI example and retains its source notices. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

## Workbench and evaluation

See the [workbench photo and evaluation results](docs/evaluation.md), including the binary confusion matrix.
