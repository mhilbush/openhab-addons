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

import java.math.BigDecimal;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.Locale;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.stream.StreamSupport;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.eclipse.jetty.client.ContentResponse;
import org.eclipse.jetty.client.HttpClient;
import org.eclipse.jetty.client.Request;
import org.eclipse.jetty.http.HttpHeader;
import org.eclipse.jetty.http.HttpMethod;
import org.eclipse.jetty.http.HttpStatus;
import org.openhab.binding.thermoworks.internal.dto.ThermoworksDeviceDTO;
import org.openhab.binding.thermoworks.internal.dto.ThermoworksResponseDTO;
import org.openhab.core.config.core.Configuration;
import org.openhab.core.thing.Bridge;
import org.openhab.core.thing.ChannelUID;
import org.openhab.core.thing.Thing;
import org.openhab.core.thing.ThingStatus;
import org.openhab.core.thing.ThingStatusDetail;
import org.openhab.core.thing.binding.BaseBridgeHandler;
import org.openhab.core.thing.binding.ThingHandler;
import org.openhab.core.types.Command;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.google.gson.Gson;
import com.google.gson.JsonSyntaxException;

/**
 * ThermoworksBridgeHandler
 *
 * @author Mark Hilbush - Initial contribution
 */
@NonNullByDefault
public class ThermoworksBridgeHandler extends BaseBridgeHandler {

    private final Logger logger = LoggerFactory.getLogger(ThermoworksBridgeHandler.class);
    private final Gson gson = new Gson();

    // private static final String API_URL_ACCOUNT = "https://cloud.thermoworks.com/api/v1/me";
    private static final String API_URL_DEVICES = "https://cloud.thermoworks.com/api/v1/devices";
    private static final int HTTP_TIMEOUT_SECONDS = 10;

    private static final int DEFAULT_TRANSMIT_INTERVAL_SECONDS = 60;
    /* Transmit intervals without a new lastSeen before a device is considered offline. */
    private static final int OFFLINE_AFTER_TRANSMIT_INTERVALS = 2;

    private static final int MINIMUM_REFRESH_INTERVAL = 15;

    private @Nullable ScheduledFuture<?> pollingJob = null;
    private @Nullable String apiKey;
    private int refreshIntervalSeconds = 60;
    private int numPollCyclesToWait = 0;

    private final HttpClient httpClient;

    private volatile @Nullable String eTag;
    private volatile @Nullable String lastPayload;

    public ThermoworksBridgeHandler(Bridge bridge, HttpClient httpClient) {
        super(bridge);
        this.httpClient = httpClient;
    }

    @Override
    public void initialize() {
        Configuration config = getConfig();

        Object intervalObj = config.get(CONFIG_REFRESH_INTERVAL_SECONDS);
        refreshIntervalSeconds = switch (intervalObj) {
            case BigDecimal seconds -> seconds.intValue();
            case Integer seconds -> seconds;
            case null, default -> 60;
        };
        if (refreshIntervalSeconds < MINIMUM_REFRESH_INTERVAL) {
            logger.debug("BridgeHandler: Refresh interval of {} is below minimum, setting to {}",
                    refreshIntervalSeconds, MINIMUM_REFRESH_INTERVAL);
            refreshIntervalSeconds = MINIMUM_REFRESH_INTERVAL;
        }
        logger.debug("BridgeHandler: Binding will poll for new data every {} seconds", refreshIntervalSeconds);

        String localApiKey = (String) config.get(CONFIG_API_KEY);
        if (localApiKey == null || localApiKey.isBlank()) {
            updateStatus(ThingStatusDetail.CONFIGURATION_ERROR, "Missing API Key");
            return;
        }
        apiKey = localApiKey;

        startPolling();
        updateStatus(ThingStatus.UNKNOWN);
    }

    @Override
    public void dispose() {
        stopPolling();
        eTag = null;
        lastPayload = null;
        super.dispose();
    }

    @Override
    public void handleCommand(ChannelUID channelUID, Command command) {
        logger.debug("BridgeHandler: Received command {} for channel {}", command, channelUID);
    }

    @Override
    public void childHandlerInitialized(ThingHandler childHandler, Thing childThing) {
        String cached = lastPayload;
        if (cached != null) {
            scheduler.execute(() -> handlePayload(cached));
        }
    }

    public @Nullable String fetchCloudData() {
        return fetchCloudData(true);
    }

    public @Nullable String fetchCloudData(boolean isPoll) {
        if (numPollCyclesToWait > 0) {
            if (isPoll) {
                numPollCyclesToWait--; // a discovery scan must not consume a poll cycle
            }
            return null;
        }
        try {
            logger.debug("BridgeHandler: Fetching data for all devices...");
            Request request = httpClient.newRequest(API_URL_DEVICES).method(HttpMethod.GET)
                    .headers(h -> h.put(HttpHeader.AUTHORIZATION, "Bearer " + apiKey))
                    .headers(h -> h.put(HttpHeader.ACCEPT, "application/json"))
                    .timeout(HTTP_TIMEOUT_SECONDS, TimeUnit.SECONDS);

            String ifNoneMatch = isPoll ? eTag : null;
            if (ifNoneMatch != null) {
                request.headers(h -> h.put(HttpHeader.IF_NONE_MATCH, ifNoneMatch));
            }
            ContentResponse response = request.send();
            int statusCode = response.getStatus();

            if (logger.isTraceEnabled()) {
                logger.debug("Dumping headers...");
                StreamSupport.stream(response.getHeaders().spliterator(), false)
                        .filter(header -> header.getName().startsWith("X-Rate"))
                        .forEach(header -> logger.debug("Response header: {}:{}", header.getName(), header.getValue()));
            }

            if (statusCode == HttpStatus.OK_200) {
                String body = response.getContentAsString();
                if (isPoll) {
                    eTag = response.getHeaders().get(HttpHeader.ETAG);
                    lastPayload = body;
                }
                updateStatus(ThingStatus.ONLINE);
                return body;
            } else if (statusCode == HttpStatus.NOT_MODIFIED_304) {
                updateStatus(ThingStatus.ONLINE);
                String cached = lastPayload;
                if (cached == null) {
                    eTag = null; // ETag without a payload: force a full fetch next time
                }
                return cached;
            } else if (statusCode == HttpStatus.UNAUTHORIZED_401 || statusCode == HttpStatus.FORBIDDEN_403) {
                updateStatus(ThingStatusDetail.CONFIGURATION_ERROR,
                        "Invalid API Key or unauthorized access (HTTP " + statusCode + ")");
            } else if (statusCode == HttpStatus.TOO_MANY_REQUESTS_429) {
                logger.info("BridgeHandler: Rate limit reached (HTTP 429), wait Retry-After seconds before polling");
                String retryAfterStr = response.getHeaders().get("Retry-After");
                logger.debug("BridgeHandler: Retry poll after {} seconds", retryAfterStr);
                updateStatus(ThingStatusDetail.CONFIGURATION_ERROR,
                        "Poll rate exceeded, retry after " + retryAfterStr + " seconds");
                numPollCyclesToWait = calculatePollCyclesToWait(retryAfterStr);
            } else {
                logger.warn("BridgeHandler: ThermoWorks Cloud API returned unexpected status code: {}", statusCode);
                updateStatus(ThingStatus.OFFLINE, String.format("Unexpected HTTP status code received %d", statusCode));
            }
        } catch (InterruptedException e) {
            // stopPolling()/dispose() cancelled this poll; the handler is going away, so don't publish status
            Thread.currentThread().interrupt();
            logger.debug("BridgeHandler: Poll interrupted, handler is shutting down");
        } catch (TimeoutException | ExecutionException e) {
            logger.debug("BridgeHandler: Communication error with ThermoWorks Cloud: {}", e.getMessage(), e);
            updateStatus(ThingStatus.OFFLINE, "Communication error with ThermoWorks Cloud: " + e.getMessage());
        }
        return null;
    }

    /*
     * Number of poll cycles to wait based on value returned in Retry-After header in HTTP 429 response
     */
    private int calculatePollCyclesToWait(@Nullable String retryAfterStr) {
        int pollCycles = 0;
        if (retryAfterStr != null && !retryAfterStr.isEmpty()) {
            try {
                int retryAfterSeconds = Integer.parseInt(retryAfterStr);
                pollCycles = retryAfterSeconds / refreshIntervalSeconds;
            } catch (NumberFormatException e) {
                // If we can't parse it, don't wait
            }
        }
        return pollCycles;
    }

    public Gson getGson() {
        return gson;
    }

    private synchronized void startPolling() {
        stopPolling();
        pollingJob = scheduler.scheduleWithFixedDelay(this::pollDeviceStatus, 4, refreshIntervalSeconds,
                TimeUnit.SECONDS);
    }

    private synchronized void stopPolling() {
        ScheduledFuture<?> localPollingJob = pollingJob;
        if (localPollingJob != null && !localPollingJob.isCancelled()) {
            localPollingJob.cancel(true);
            pollingJob = null;
        }
    }

    private void pollDeviceStatus() {
        logger.debug("BridgeHandler: Polling ThermoWorks Cloud API for device status...");
        try {
            String devices = fetchCloudData();
            if (devices != null) {
                if (logger.isTraceEnabled()) {
                    logger.trace("BridgeHandler: Received device data: {}", devices);
                }
                handlePayload(devices);
            }
        } catch (Exception e) {
            logger.info("BridgeHandler: Exception polling ThermoWorks Cloud API: {}", e.getMessage(), e);
            updateStatus(ThingStatusDetail.COMMUNICATION_ERROR, e.getMessage());
        }
    }

    private void handlePayload(@Nullable String jsonResponseBody) {
        logger.debug("BridgeHandler: Handling payload received from cloud API");
        ThermoworksResponseDTO response;
        try {
            response = gson.fromJson(jsonResponseBody, ThermoworksResponseDTO.class);
        } catch (JsonSyntaxException e) {
            logger.debug("BridgeHandler: Exception parsing JSON response from Cloud API: {}", e.getMessage(), e);
            return;
        }
        if (response == null || response.getDevices() == null) {
            logger.info("BridgeHandler: Payload is null or contains no devices");
            return;
        }

        for (ThermoworksDeviceDTO device : response.getDevices()) {
            if (device == null) {
                continue;
            }
            String serialNumber = device.getSerialNumber();
            if (serialNumber == null || serialNumber.isBlank()) {
                logger.warn("BridgeHandler: Device serial number is null or empty, cannot update device state");
                continue;
            }
            String model = device.getModel() != null ? device.getModel().toUpperCase(Locale.ROOT) : "";
            logger.debug("BridgeHandler: Handling device update for model <{}> with serial number {}", model,
                    serialNumber);

            ThermoworksDeviceHandler handler = getDeviceHandler(serialNumber);
            if (handler != null) {
                logger.debug("BridgeHandler: Sending payload to thing handler for serial number {}", serialNumber);
                device.setIsOnline(
                        isDeviceOnline(device.getLastUpdated(), device.getTransmitIntervalSeconds(), Instant.now()));
                handler.handlePayloadUpdate(device);
            }
        }
    }

    static boolean isDeviceOnline(@Nullable String lastSeen, @Nullable Integer transmitIntervalSeconds, Instant now) {
        if (lastSeen == null) {
            return false;
        }
        Instant lastSeenInstant;
        try {
            lastSeenInstant = OffsetDateTime.parse(lastSeen).toInstant();
        } catch (DateTimeParseException e) {
            return false;
        }
        int interval = transmitIntervalSeconds != null && transmitIntervalSeconds > 0 ? transmitIntervalSeconds
                : DEFAULT_TRANSMIT_INTERVAL_SECONDS;
        Duration age = Duration.between(lastSeenInstant, now);
        return age.compareTo(Duration.ofSeconds((long) interval * OFFLINE_AFTER_TRANSMIT_INTERVALS)) < 0;
    }

    private @Nullable ThermoworksDeviceHandler getDeviceHandler(String serialNumber) {
        for (Thing thing : getThing().getThings()) {
            if (thing.getHandler() instanceof ThermoworksDeviceHandler && serialNumberMatches(thing, serialNumber)) {
                logger.debug("BridgeHandler: Found device handler for serialNumber: {}", serialNumber);
                return (ThermoworksDeviceHandler) thing.getHandler();
            }
        }
        return null;
    }

    private boolean serialNumberMatches(Thing thing, String serialNumber) {
        String thingSerial = (String) thing.getConfiguration().get(CONFIG_SERIALNUMBER);
        return serialNumber.equals(thingSerial.replace(":", "").toLowerCase());
    }
}
