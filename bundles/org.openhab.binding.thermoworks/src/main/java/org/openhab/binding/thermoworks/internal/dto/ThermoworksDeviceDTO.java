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
package org.openhab.binding.thermoworks.internal.dto;

import java.util.List;
import java.util.Locale;

import org.eclipse.jdt.annotation.NonNull;
import org.eclipse.jdt.annotation.Nullable;

import com.google.gson.annotations.SerializedName;

/**
 *
 * ThermoworksDeviceDTO
 *
 * @author Mark Hilbush - Initial contribution
 */
public class ThermoworksDeviceDTO {

    @SerializedName("serial")
    private String serialNumber;

    @SerializedName("label")
    private String name;

    @SerializedName("model")
    private String model;

    @SerializedName("firmware")
    private String firmwareVersion;

    @SerializedName("battery")
    private Integer batteryLevel;

    @SerializedName("batteryState")
    private String batteryState;

    @SerializedName("wifiSignal")
    private Integer wifiSignal;

    @SerializedName("gatewaySignal")
    private Integer gatewaySignal;

    @SerializedName("online")
    private Boolean isOnline;

    @SerializedName("lastSeen")
    private String lastUpdated;

    @SerializedName("transmitIntervalSeconds")
    private Integer transmitIntervalSeconds;

    @SerializedName(value = "channels", alternate = { "probes" })
    private List<ThermoworksProbeDTO> probes;

    public ThermoworksDeviceDTO() {
    }

    public String getSerialNumber() {
        return normalizeSerial(serialNumber);
    }

    public String getSerialNumberRaw() {
        return serialNumber;
    }

    public void setSerialNumber(String serialNumber) {
        this.serialNumber = serialNumber;
    }

    public String getName() {
        return name;
    }

    public void setName(String name) {
        this.name = name;
    }

    public String getModel() {
        return model;
    }

    public void setModel(String model) {
        this.model = model;
    }

    public String getFirmwareVersion() {
        return firmwareVersion;
    }

    public void setFirmwareVersion(String firmwareVersion) {
        this.firmwareVersion = firmwareVersion;
    }

    public Integer getBatteryLevel() {
        return batteryLevel;
    }

    public void setBatteryLevel(Integer batteryLevel) {
        this.batteryLevel = batteryLevel;
    }

    public String getBatteryState() {
        return batteryState;
    }

    public void setBatteryState(String batteryState) {
        this.batteryState = batteryState;
    }

    public Integer getRssi() {
        if (wifiSignal != null) {
            return wifiSignal;
        }
        return gatewaySignal;
    }

    public void setRssi(Integer wifiSignal) {
        this.wifiSignal = wifiSignal;
        this.gatewaySignal = wifiSignal;
    }

    public @NonNull Boolean getIsOnline() {
        return isOnline == null ? Boolean.FALSE : isOnline;
    }

    public void setIsOnline(Boolean isOnline) {
        this.isOnline = isOnline;
    }

    public String getLastUpdated() {
        return lastUpdated;
    }

    public Integer getTransmitIntervalSeconds() {
        return transmitIntervalSeconds;
    }

    public void setLastUpdated(String lastUpdated) {
        this.lastUpdated = lastUpdated;
    }

    public List<ThermoworksProbeDTO> getProbes() {
        return probes;
    }

    public void setProbes(List<ThermoworksProbeDTO> probes) {
        this.probes = probes;
    }

    /**
     * Normalizes the serial number by removing colons and converting to lowercase.
     *
     * @param raw the raw serial number
     * @return the normalized serial number or null if the input is null
     */
    public static @Nullable String normalizeSerial(String raw) {
        return raw == null ? null : raw.replace(":", "").trim().toLowerCase(Locale.ROOT);
    }
}
