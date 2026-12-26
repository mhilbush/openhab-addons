# ThermoWorks Binding

This binding integrates ThermoWorks WiFi thermometers (Signals and Smoke) and wireless thermometers (RFX Gateway and RFX Meat) through the ThermoWorks Cloud API.

## Supported Things

This binding supports a Thermoworks cloud account bridge and individual ThermoWorks devices with multi-probe capabilities.
A generic thing type is provided for devices that might be discovered but are not yet supported by the binding.
Generic devices will have very limited functionality (i.e. one temperature probe that may or may not work).

| Thing Type                | ID           | Description                                                                                                   |
|---------------------------|--------------|---------------------------------------------------------------------------------------------------------------|
| ThermoWorks Account       | account      | Bridge thing handling authentication and communication with the ThermoWorks Cloud API.                        |
| ThermoWorks RFX Gateway   | rfx-gateway  | A WiFi gateway that relays RFX Meat wireless probe data to the ThermoWorks Cloud, with one wired probe input  |
| ThermoWorks RFX Meat      | rfx-meat     | An RFX Meat Wireless probe                                                                                    |
| ThermoWorks RFX Meat Mini | rfx-meat     | An RFX Meat Mini Wireless probe                                                                               |
| ThermoWorks Signals       | signals      | A Signals device with 4 temperature probes                                                                    |
| ThermoWorks Smoke         | smoke        | A Smoke device with 2 temperature probes                                                                      |
| ThermoWorks Generic       | generic      | A thing type assigned when the model is not recognized/supported by the binding                               |

Note: RFX Meat probes communicate through the RFX Gateway but are separate things; the gateway thing reports only its own wired probe.

## Discovery

Once the **ThermoWorks Account** bridge is created and configured with a valid API key, you can manually run a discovery scan to
find the ThermoWorks devices in your Thermoworks cloud account that are assigned to this API key.

## Thing Configuration

### ThermoWorks Account

The account bridge requires your ThermoWorks cloud API key and a refresh interval.
The API key is created in your Thermoworks Cloud account at cloud.thermoworks.com.
At the time you create your API key, you can assign one, more than one, or all of your devices to an API key.
Configuring a fast polling interval may result in rate limiting / throttling of cloud API requests.
Each refresh makes one request to the ThermoWorks Cloud.
Accounts have per-minute and per-day request limits (for example 4 per minute and 3000 per day on the free tier), so intervals under about 30 seconds can exhaust the daily limit.
The binding logs a warning when the configured interval is too aggressive for your account.

| Parameter              | Type    | Required   | Default | Description                                             |
|------------------------|---------|------------|---------|---------------------------------------------------------|
| apiKey                 | Text    | Yes        |  none   | API key created in your ThermoWorks cloud account       |
| refreshIntervalSeconds | Integer | Yes        |    60   | Data polling interval in seconds (minimum 15 seconds)   |

### ThermoWorks Devices

Devices are typically discovered automatically, but also can be added manually.

| Parameter      | Type | Required | Description                                                                                                                                                         |
|----------------|------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| serialNumber   | Text | Yes      | Unique ThermoWorks device identifier (found in the smartphone app or inbox discovery). Not case sensitive; colons are ignored (CC:87:09:BE:42:F5 and cc8709be42f5 are equivalent)  |

## Channels

### ThermoWorks Devices

ThermoWorks devices provide channels for device online state, battery level, WiFi signal strength, and channels for up to 4 probes,
depending on the device model.
All channels are readonly as the Thermoworks cloud API does not support updates.
Probe channels will report UNDEF when the device is offline.

| Channel                        | Item Type                | Description                                          |
|--------------------------------|--------------------------|------------------------------------------------------|
| online                         | Switch                   | Online status of the physical device (ON / OFF)      |
| last-updated                   | DateTime                 | Time when the device readings were last updated      |
| rssi                           | Number:Power             | Wi-Fi / Bluetooth RSSI signal strength (dBm)         |
| battery-level                  | Number:Dimensionless     | Remaining battery percentage (0–100%)                |
| battery-state                  | String                   | Battery is charging or discharging                   |
|                                |                          |                                                      |
| probe1-temperature             | Number:Temperature       | Current temperature reading for probe                |
| probe1-label                   | String                   | Label assigned to the probe                          |
| probe1-alarm                   | Switch                   | Active alarm indicator for probe (ON / OFF)          |
| probe1-alarm-high-enabled      | Switch                   | High temperature alarm enabled                       |
| probe1-alarm-high-temperature  | Number:Temperature       | Temperature at which to alarm                        |
| probe1-alarm-high-alarm        | Switch                   | Indicates if high temperature alarm is triggered     |
| probe1-alarm-low-enabled       | Switch                   | Low temperature alarm enabled                        |
| probe1-alarm-low-temperature   | Number:Temperature       | Temperature at which to alarm                        |
| probe1-alarm-low-alarm         | Switch                   | Indicates if low temperature alarm is triggered      |
| probe1-minimum-temperature     | Number:Temperature       | Minimum temperature                                  |
| probe1-maximum-temperature     | Number:Temperature       | Maximum temperature                                  |
|                                |                          |                                                      |
| probe2-temperature             | Number:Temperature       | Current temperature reading for probe                |
| probe2-label                   | String                   | Label assigned to the probe                          |
| probe2-alarm                   | Switch                   | Active alarm indicator for probe (ON / OFF)          |
| probe2-alarm-high-enabled      | Switch                   | High temperature alarm enabled                       |
| probe2-alarm-high-temperature  | Number:Temperature       | Temperature at which to alarm                        |
| probe2-alarm-high-alarm        | Switch                   | Indicates if high temperature alarm is triggered     |
| probe2-alarm-low-enabled       | Switch                   | Low temperature alarm enabled                        |
| probe2-alarm-low-temperature   | Number:Temperature       | Temperature at which to alarm                        |
| probe2-alarm-low-alarm         | Switch                   | Indicates if low temperature alarm is triggered      |
| probe2-minimum-temperature     | Number:Temperature       | Minimum temperature                                  |
| probe2-maximum-temperature     | Number:Temperature       | Maximum temperature                                  |
|                                |                          |                                                      |
| probe3-temperature             | Number:Temperature       | Current temperature reading for probe                |
| probe3-label                   | String                   | Label assigned to the probe                          |
| probe3-alarm                   | Switch                   | Active alarm indicator for probe (ON / OFF)          |
| probe3-alarm-high-enabled      | Switch                   | High temperature alarm enabled                       |
| probe3-alarm-high-temperature  | Number:Temperature       | Temperature at which to alarm                        |
| probe3-alarm-high-alarm        | Switch                   | Indicates if high temperature alarm is triggered     |
| probe3-alarm-low-enabled       | Switch                   | Low temperature alarm enabled                        |
| probe3-alarm-low-temperature   | Number:Temperature       | Temperature at which to alarm                        |
| probe3-alarm-low-alarm         | Switch                   | Indicates if low temperature alarm is triggered      |
| probe3-minimum-temperature     | Number:Temperature       | Minimum temperature                                  |
| probe3-maximum-temperature     | Number:Temperature       | Maximum temperature                                  |
|                                |                          |                                                      |
| probe4-temperature             | Number:Temperature       | Current temperature reading for probe                |
| probe4-label                   | String                   | Label assigned to the probe                          |
| probe4-alarm                   | Switch                   | Active alarm indicator for probe (ON / OFF)          |
| probe4-alarm-high-enabled      | Switch                   | High temperature alarm enabled                       |
| probe4-alarm-high-temperature  | Number:Temperature       | Temperature at which to alarm                        |
| probe4-alarm-high-alarm        | Switch                   | Indicates if high temperature alarm is triggered     |
| probe4-alarm-low-enabled       | Switch                   | Low temperature alarm enabled                        |
| probe4-alarm-low-temperature   | Number:Temperature       | Temperature at which to alarm                        |
| probe4-alarm-low-alarm         | Switch                   | Indicates if low temperature alarm is triggered      |
| probe4-minimum-temperature     | Number:Temperature       | Minimum temperature                                  |
| probe4-maximum-temperature     | Number:Temperature       | Maximum temperature                                  |

## Full Example

### `thermoworks.things`

```openhab
Bridge thermoworks:account:account "ThermoWorks Account" [ apiKey="sdkswjhdxkjwnecoiweoiwq", refreshIntervalSeconds=60 ] {
    Thing signals 60c971b8ba40 "My Signals" [ serialNumber="60c971b8ba40" ]
}
```

### `thermoworks.items`

```openhab
// Device Channels
Number:Dimensionless  Signals_BatteryLevel        "Signals Battery Level [%d %%]"     <battery>     {channel="thermoworks:signals:account:60c971b8ba40:battery-level"}
Number:Power          Signals_RSSI                "Signals Signal [%d dBm]"                          {channel="thermoworks:signals:account:60c971b8ba40:rssi"}
Switch                Signals_Online              "Signals Online [%s]"                          {channel="thermoworks:signals:account:60c971b8ba40:online"}

// Probe 1 Channels
Number:Temperature    Signals_Probe1_Temperature  "Probe 1 Temperature [%.1f °F]"  <temperature>  {channel="thermoworks:signals:account:60c971b8ba40:probe1-temperature"}
Switch                Signals_Probe1_Alarm        "Probe 1 Alarm [%s]"             <alarm>        {channel="thermoworks:signals:account:60c971b8ba40:probe1-alarm"}
String                Signals_Probe1_Label        "Probe 1 Label [%s]"             <text>         {channel="thermoworks:signals:account:60c971b8ba40:probe1-label"}

// Probe 2 Channels
Number:Temperature    Signals_Probe2_Temp         "Probe 2 Temperature [%.1f °F]"  <temperature>  {channel="thermoworks:signals:account:60c971b8ba40:probe2-temperature"}
Switch                Signals_Probe2_Alarm        "Probe 2 Alarm [%s]"             <alarm>        {channel="thermoworks:signals:account:60c971b8ba40:probe2-alarm"}
String                Signals_Probe2_Label        "Probe 2 Label [%s]"             <text>         {channel="thermoworks:signals:account:60c971b8ba40:probe2-label"}
```

### `thermoworks.sitemap`

```openhab
sitemap thermoworks label="ThermoWorks Monitoring" {
    Frame label="Signals Status" {
        Text item=Signals_Online
        Text item=Signals_BatteryLevel
        Text item=Signals_RSSI
    }

    Frame label="Probe 1 - Pork Butt" {
        Text item=Signals_Probe1_Temperature
        Text item=Signals_Probe1_Alarm
        Text item=Signals_Probe1_Label
    }

    Frame label="Probe 2 - Brisket" {
        Text item=Signals_Probe2_Temperature
        Text item=Signals_Probe2_Alarm
        Text item=Signals_Probe2_Label
    }
}
```
