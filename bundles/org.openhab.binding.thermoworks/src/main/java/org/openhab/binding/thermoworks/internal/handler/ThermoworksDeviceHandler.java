/*
 * Copyright (c) 2010-2026 Contributors to the openHAB project
 *
 * See the NOTICE file(s) distributed with this work for additional
 * information.
 *
 * This program and the accompanying materials are made available under the
 * terms of the Eclipse Public License 2.0 which is available at
 * http://www.eclipse.org/legal/epl-2.0
 *
 * SPDX-License-Identifier: EPL-2.0
 */
package org.openhab.binding.thermoworks.internal.handler;

import static org.openhab.binding.thermoworks.internal.ThermoworksBindingConstants.*;

import java.time.ZonedDateTime;
import java.time.format.DateTimeParseException;
import java.util.List;

import javax.measure.Unit;
import javax.measure.quantity.Temperature;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.openhab.binding.thermoworks.internal.dto.ThermoworksDeviceDTO;
import org.openhab.binding.thermoworks.internal.dto.ThermoworksProbeDTO;
import org.openhab.core.library.types.DateTimeType;
import org.openhab.core.library.types.OnOffType;
import org.openhab.core.library.types.QuantityType;
import org.openhab.core.library.types.StringType;
import org.openhab.core.library.unit.ImperialUnits;
import org.openhab.core.library.unit.SIUnits;
import org.openhab.core.library.unit.Units;
import org.openhab.core.thing.Bridge;
import org.openhab.core.thing.ChannelUID;
import org.openhab.core.thing.Thing;
import org.openhab.core.thing.ThingStatus;
import org.openhab.core.thing.ThingTypeUID;
import org.openhab.core.thing.binding.BaseThingHandler;
import org.openhab.core.types.Command;
import org.openhab.core.types.UnDefType;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 *
 * ThermoworksDeviceHandler
 *
 * @author Mark Hilbush - Initial contribution
 */
@NonNullByDefault
public class ThermoworksDeviceHandler extends BaseThingHandler {

    // Returned for a channel if there is no probe connected
    private static final String NO_PROBE = "NO PROBE";

    // The channel of an RFX Meat probe that is the lowest temperature across all 4 sensors
    private static final String COMPUTED = "computed";

    private static final int CHANNELS_1 = 1;
    private static final int CHANNELS_2 = 2;
    private static final int CHANNELS_4 = 4;

    private final Logger logger = LoggerFactory.getLogger(ThermoworksDeviceHandler.class);

    public ThermoworksDeviceHandler(Thing thing) {
        super(thing);
    }

    @Override
    public void initialize() {
        updateStatus(ThingStatus.ONLINE);
    }

    @Override
    public void handleCommand(ChannelUID channelUID, Command command) {
        // ThermoWorks Developer Cloud API is currently read-only for device telemetry
    }

    public void handlePayloadUpdate(ThermoworksDeviceDTO deviceDto) {
        logger.debug("Handling payload update for device {} ({})", deviceDto.getSerialNumber(),
                getThing().getThingTypeUID());

        ThermoworksBridgeHandler bridgeHandler = getBridgeHandler();
        if (bridgeHandler == null) {
            logger.warn("No bridge handler found for device: {}", deviceDto.getSerialNumber());
            return;
        }

        String serialNumber = deviceDto.getSerialNumber();
        if (serialNumber == null || serialNumber.isEmpty()) {
            logger.warn("Device serial number is null or empty, cannot update device state");
            return;
        }

        Boolean isOnline = deviceDto.getIsOnline();

        Integer batteryLevel = deviceDto.getBatteryLevel();
        updateState(CHANNEL_BATTERYLEVEL,
                batteryLevel != null ? new QuantityType<>(batteryLevel, Units.PERCENT) : UnDefType.UNDEF);

        String batteryState = deviceDto.getBatteryState();
        updateState(CHANNEL_BATTERY_STATE, batteryState != null ? new StringType(batteryState) : UnDefType.UNDEF);

        Integer rssi = deviceDto.getRssi();
        // updateState(CHANNEL_RSSI, rssi != null ? new DecimalType(rssi) : UnDefType.UNDEF);
        updateState(CHANNEL_RSSI, rssi != null ? new QuantityType<>(rssi, Units.DECIBEL_MILLIWATTS) : UnDefType.UNDEF);

        updateState(CHANNEL_ONLINE, deviceDto.getIsOnline() ? OnOffType.ON : OnOffType.OFF);

        String lastUpdated = deviceDto.getLastUpdated();
        if (lastUpdated != null) {
            try {
                updateState(CHANNEL_LAST_UPDATED, new DateTimeType(ZonedDateTime.parse(lastUpdated)));
            } catch (DateTimeParseException e) {
                logger.info("Failed to parse lastUpdated timestamp for device {}: {}", serialNumber, lastUpdated);
                updateState(CHANNEL_LAST_UPDATED, UnDefType.UNDEF);
            }
        }

        // Process the specific channels for an RFX Gateway device
        if (getThing().getThingTypeUID().equals(THING_TYPE_RFX_GATEWAY)) {
            logger.debug("Processing probe for RFX Gateway device {}", serialNumber);
            updateProbesState(serialNumber, isOnline, deviceDto, CHANNELS_1);
        }

        // Process the probes for an RFX Meat device, the "computed" probe is the
        // lowest temperature accross all 4 physical temerature sensors
        ThingTypeUID thingType = getThing().getThingTypeUID();

        if (thingType.equals(THING_TYPE_RFX_MEAT_PROBE) || thingType.equals(THING_TYPE_RFX_MEAT_MINI_PROBE)) {
            logger.debug("Processing probes for RFX Meat/Mini device {}", serialNumber);
            List<ThermoworksProbeDTO> probes = deviceDto.getProbes();
            if (probes != null) {
                for (int i = 0; i < probes.size(); i++) {
                    ThermoworksProbeDTO probe = probes.get(i);
                    if (COMPUTED.equals(probe.getType())) {
                        updateProbeState(serialNumber, isOnline, probe, 1);
                    }
                }
            }
        }

        // Process the probes for a Smoke device
        if (thingType.equals(THING_TYPE_SMOKE)) {
            logger.debug("Processing probes for Smoke device {}", serialNumber);
            updateProbesState(serialNumber, isOnline, deviceDto, CHANNELS_2);
        }

        // Process the probes for a Signals device
        if (thingType.equals(THING_TYPE_SIGNALS)) {
            logger.debug("Processing probes for Signals device {}", serialNumber);
            updateProbesState(serialNumber, isOnline, deviceDto, CHANNELS_4);
        }

        // Process the probes for a Generic device
        if (thingType.equals(THING_TYPE_GENERIC)) {
            logger.debug("Processing probes for Generic/Unknown device {}", serialNumber);
            updateProbesState(serialNumber, isOnline, deviceDto, CHANNELS_1);
        }
    }

    private void updateProbesState(String serialNumber, Boolean isOnline, ThermoworksDeviceDTO deviceDto,
            int expectedProbeCount) {
        if (deviceDto.getProbes() != null) {
            List<ThermoworksProbeDTO> probes = deviceDto.getProbes();
            if (probes != null) {
                if (probes.size() == expectedProbeCount) {
                    for (int i = 0; i < probes.size(); i++) {
                        ThermoworksProbeDTO probe = probes.get(i);
                        updateProbeState(serialNumber, isOnline, probe, probe.getProbeId());
                    }
                } else {
                    logger.info("Unexpected number of probes for device {}: expected {}, got {}", serialNumber,
                            expectedProbeCount, probes.size());
                }
            }
        }
    }

    public void updateProbeState(String serialNumber, Boolean isOnline, ThermoworksProbeDTO probe, int probeIndex) {
        if (!probe.isEnabled()) {
            logger.debug("Probe {} on device {} is DISABLED, setting channel states to UNDEF", probeIndex,
                    serialNumber);
            setProbeChannelsToUndefined(probeIndex);
            return;
        }
        if (!isOnline) {
            logger.debug("Probe {} on device {} is OFFLINE, setting probe {} channel states to UNDEF", probeIndex,
                    serialNumber, probeIndex);
            setProbeChannelsToUndefined(probeIndex);
            return;
        }
        String probeStatus = probe.getStatus();
        if (probeStatus == null || NO_PROBE.equals(probeStatus)) {
            logger.debug("No probe detected on channel {} for device: {}", probeIndex, serialNumber);
            setProbeChannelsToUndefined(probeIndex);
            return;
        }

        Unit<Temperature> tempUnit;
        Double tempValue;
        tempValue = probe.getCurrentTemperature();
        tempUnit = convertTemperatureUnit(probe.getTemperatureUnit());
        if (tempValue == null || tempUnit == null) {
            setProbeChannelsToUndefined(probeIndex);
            return;
        }

        String temperatureChannelId = CHANNEL_PROBE_PREFIX + probeIndex + CHANNEL_PROBE_TEMP_SUFFIX;
        String labelChannelId = CHANNEL_PROBE_PREFIX + probeIndex + CHANNEL_PROBE_LABEL_SUFFIX;
        String alarmChannelId = CHANNEL_PROBE_PREFIX + probeIndex + CHANNEL_PROBE_ALARM_SUFFIX;
        String minTemperatureChannelId = CHANNEL_PROBE_PREFIX + probeIndex + CHANNEL_PROBE_MIN_TEMP_SUFFIX;
        String maxTemperatureChannelId = CHANNEL_PROBE_PREFIX + probeIndex + CHANNEL_PROBE_MAX_TEMP_SUFFIX;
        String alarmHighTemperatureChannelId = CHANNEL_PROBE_PREFIX + probeIndex + CHANNEL_PROBE_ALARM_HIGH_TEMP_SUFFIX;
        String alarmHighEnabledChannelId = CHANNEL_PROBE_PREFIX + probeIndex + CHANNEL_PROBE_ALARM_HIGH_ENABLED_SUFFIX;
        String alarmHighAlarmChannelId = CHANNEL_PROBE_PREFIX + probeIndex + CHANNEL_PROBE_ALARM_HIGH_ALARM_SUFFIX;
        String alarmLowTemperatureChannelId = CHANNEL_PROBE_PREFIX + probeIndex + CHANNEL_PROBE_ALARM_LOW_TEMP_SUFFIX;
        String alarmLowEnabledChannelId = CHANNEL_PROBE_PREFIX + probeIndex + CHANNEL_PROBE_ALARM_LOW_ENABLED_SUFFIX;
        String alarmLowAlarmChannelId = CHANNEL_PROBE_PREFIX + probeIndex + CHANNEL_PROBE_ALARM_LOW_ALARM_SUFFIX;

        logger.debug("Updating channels for probe {} on device {} ", probeIndex, serialNumber);
        updateState(temperatureChannelId, new QuantityType<>(tempValue, tempUnit));
        updateState(labelChannelId, probe.getLabel() != null ? new StringType(probe.getLabel()) : UnDefType.UNDEF);
        updateState(alarmChannelId, probe.getIsAlarmTriggered() ? OnOffType.ON : OnOffType.OFF);

        tempValue = probe.getMinimumTemperature();
        updateState(minTemperatureChannelId,
                tempValue != null ? new QuantityType<>(tempValue, tempUnit) : UnDefType.UNDEF);

        tempValue = probe.getMaximumTemperature();
        updateState(maxTemperatureChannelId,
                tempValue != null ? new QuantityType<>(tempValue, tempUnit) : UnDefType.UNDEF);

        // Note high and low alarm temperatures are Integers
        Integer tempValueInt;
        tempValueInt = probe.getAlarmHighTemperature();
        updateState(alarmHighTemperatureChannelId,
                tempValueInt != null ? new QuantityType<>(tempValueInt, tempUnit) : UnDefType.UNDEF);
        updateState(alarmHighEnabledChannelId, probe.getIsAlarmHighEnabled() ? OnOffType.ON : OnOffType.OFF);
        updateState(alarmHighAlarmChannelId, probe.getIsAlarmHighTriggered() ? OnOffType.ON : OnOffType.OFF);

        tempValueInt = probe.getAlarmLowTemperature();
        updateState(alarmLowTemperatureChannelId,
                tempValueInt != null ? new QuantityType<>(tempValueInt, tempUnit) : UnDefType.UNDEF);
        updateState(alarmLowEnabledChannelId, probe.getIsAlarmLowEnabled() ? OnOffType.ON : OnOffType.OFF);
        updateState(alarmLowAlarmChannelId, probe.getIsAlarmLowTriggered() ? OnOffType.ON : OnOffType.OFF);
    }

    private void setProbeChannelsToUndefined(int probeIndex) {
        updateState(CHANNEL_PROBE_PREFIX + probeIndex + CHANNEL_PROBE_TEMP_SUFFIX, UnDefType.UNDEF);
        updateState(CHANNEL_PROBE_PREFIX + probeIndex + CHANNEL_PROBE_LABEL_SUFFIX, UnDefType.UNDEF);
        updateState(CHANNEL_PROBE_PREFIX + probeIndex + CHANNEL_PROBE_ALARM_SUFFIX, UnDefType.UNDEF);
        updateState(CHANNEL_PROBE_PREFIX + probeIndex + CHANNEL_PROBE_MIN_TEMP_SUFFIX, UnDefType.UNDEF);
        updateState(CHANNEL_PROBE_PREFIX + probeIndex + CHANNEL_PROBE_MAX_TEMP_SUFFIX, UnDefType.UNDEF);
        updateState(CHANNEL_PROBE_PREFIX + probeIndex + CHANNEL_PROBE_ALARM_HIGH_TEMP_SUFFIX, UnDefType.UNDEF);
        updateState(CHANNEL_PROBE_PREFIX + probeIndex + CHANNEL_PROBE_ALARM_HIGH_ENABLED_SUFFIX, UnDefType.UNDEF);
        updateState(CHANNEL_PROBE_PREFIX + probeIndex + CHANNEL_PROBE_ALARM_HIGH_ALARM_SUFFIX, UnDefType.UNDEF);
        updateState(CHANNEL_PROBE_PREFIX + probeIndex + CHANNEL_PROBE_ALARM_LOW_TEMP_SUFFIX, UnDefType.UNDEF);
        updateState(CHANNEL_PROBE_PREFIX + probeIndex + CHANNEL_PROBE_ALARM_LOW_ENABLED_SUFFIX, UnDefType.UNDEF);
        updateState(CHANNEL_PROBE_PREFIX + probeIndex + CHANNEL_PROBE_ALARM_LOW_ALARM_SUFFIX, UnDefType.UNDEF);
    }

    private @Nullable Unit<Temperature> convertTemperatureUnit(@Nullable String tempUnit) {
        if (tempUnit == null) {
            return null;
        }
        if ("C".equals(tempUnit)) {
            return SIUnits.CELSIUS;
        } else if ("F".equals(tempUnit)) {
            return ImperialUnits.FAHRENHEIT;
        } else {
            return null;
        }
    }

    @Nullable
    ThermoworksBridgeHandler getBridgeHandler() {
        Bridge bridge = getBridge();
        if (bridge == null) {
            logger.info("No bridge found for device {}", getThing().getUID());
            return null;
        }
        return (ThermoworksBridgeHandler) bridge.getHandler();
    }
}
