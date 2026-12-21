# Standalone Bench Guard receiver

This ESP-IDF project runs the saved all-object KNN model on an ESP32-S3 and sends experimental events directly to Blynk over HTTPS. The computer is needed for setup and flashing. After flashing, power the receiver from a USB power supply. Keep the existing sender powered.

## Network requirements

The receiver joins your router as a station. Your sender uses ESP-NOW on channel 11, so configure the router's 2.4 GHz network to use channel 11. The receiver checks the channel after connecting. The router and sender must remain on that channel. Differences in channel bandwidth and CSI format can affect the model. This firmware accepts the 384-byte CSI format used by the saved model and filters for sender MAC 1a:00:00:00:00:00.

## Configure and flash

Open the ESP-IDF terminal in this folder. Run the following commands one at a time.

```powershell
idf.py set-target esp32s3
idf.py menuconfig
```

Under **Bench Guard**, enter the router SSID, password and Blynk device token. Set the Blynk hostname to your device's cloud host if your account uses a regional host. Leave the event code as `bench_tamper` if that event is configured in your Blynk template. Save and exit.

```powershell
idf.py build
idf.py -p COM12 flash monitor
```

Use the actual receiver port if it differs. Close any other serial monitor first. The monitor is optional after flashing and can be closed with Ctrl+]. The board logs predictions, connection state and Blynk HTTP results without printing the token. The token and Wi-Fi password are stored in the local sdkconfig and firmware image. Keep those files private.

## Test

Place all objects at their trained home positions before powering on. The detector waits for two safe windows before arming. It requires two matching alert windows to send an event, and two safe windows to re-arm. Each window spans 20 seconds and is evaluated every 5 seconds. If the model keeps predicting an alert at startup, it will remain unarmed. The saved model has substantial false alerts and missed detections. Check predictions and Blynk's device timeline before a demonstration.

Configure smartphone push notifications for the `bench_tamper` event in Blynk Console. Blynk HTTPS events are subject to the account's event limits.

## Model

The included model header was exported from `../desktop/csi_knn_current.json`. To regenerate it from the workspace root, run

```powershell
python .\receiver\export_model.py .\desktop\csi_knn_current.json .\receiver\main\model.h
```

Rebuild and flash after changing the model. The firmware computes normalized CSI amplitude mean and spread and uses the saved KNN samples. Its gain handling and timing can differ from the PC capture pipeline, so validate it on the physical receiver.

