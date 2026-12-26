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
import org.openhab.binding.thermoworks.internal.dto.ThermoworksAccountDTO;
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

    private static final String API_URL_ACCOUNT = "https://cloud.thermoworks.com/api/v1/me";
    private static final String API_URL_DEVICES = "https://cloud.thermoworks.com/api/v1/devices";
    private static final int HTTP_TIMEOUT_SECONDS = 10;

    private static final int DEFAULT_TRANSMIT_INTERVAL_SECONDS = 60;
    /* Transmit intervals without a new lastSeen before a device is considered offline. */
    private static final int OFFLINE_AFTER_TRANSMIT_INTERVALS = 2;

    private static final int MINIMUM_REFRESH_INTERVAL = 15;

    private final HttpClient httpClient;

    private @Nullable ScheduledFuture<?> pollingJob = null;

    private volatile @Nullable String apiKey;
    private volatile int refreshIntervalSeconds = 60;
    private volatile int numPollCyclesToWait = 0;
    private volatile @Nullable String eTag;
    private volatile @Nullable String lastPayload;
    private boolean haveAccountInformation = false;
    private int perDayRateLimit = 3000;
    private int perMinuteRateLimit = 4;
    private int recommendedPollSeconds = 60;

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
            logger.debug("Refresh interval of {} is below minimum, setting to {}", refreshIntervalSeconds,
                    MINIMUM_REFRESH_INTERVAL);
            refreshIntervalSeconds = MINIMUM_REFRESH_INTERVAL;
        }
        logger.debug("Binding will poll for new data every {} seconds", refreshIntervalSeconds);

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
        numPollCyclesToWait = 0;
        haveAccountInformation = false;
        perDayRateLimit = 3000;
        perMinuteRateLimit = 4;
        recommendedPollSeconds = 60;
        super.dispose();
    }

    @Override
    public void handleCommand(ChannelUID channelUID, Command command) {
        logger.debug("Received command {} for channel {}", command, channelUID);
    }

    @Override
    public void childHandlerInitialized(ThingHandler childHandler, Thing childThing) {
        String cached = lastPayload;
        if (cached != null) {
            scheduler.execute(() -> handlePayload(cached));
        }
    }

    public @Nullable String fetchThermometerData() {
        return fetchCloudData(true);
    }

    private void fetchAccountInformation() {
        try {
            logger.debug("Fetching account information...");
            Request request = httpClient.newRequest(API_URL_ACCOUNT).method(HttpMethod.GET)
                    .headers(h -> h.put(HttpHeader.AUTHORIZATION, "Bearer " + apiKey))
                    .headers(h -> h.put(HttpHeader.ACCEPT, "application/json"))
                    .timeout(HTTP_TIMEOUT_SECONDS, TimeUnit.SECONDS);

            ContentResponse response = request.send();
            int statusCode = response.getStatus();

            if (statusCode == HttpStatus.OK_200) {
                logger.debug("Successfully retrieved account information");
                String body = response.getContentAsString();
                logger.trace("Account information: {}", body);
                ThermoworksAccountDTO accountInfo;
                try {
                    accountInfo = gson.fromJson(body, ThermoworksAccountDTO.class);
                    if (accountInfo == null || accountInfo.getRateLimit() == null
                            || accountInfo.getRateLimit().getPerDay() == null
                            || accountInfo.getRateLimit().getPerMinute() == null
                            || accountInfo.getRecommendedPollSeconds() == null) {
                        logger.info("Can't get rate limits from account information response. Using defaults");
                        return;
                    }
                    perDayRateLimit = accountInfo.getRateLimit().getPerDay();
                    perMinuteRateLimit = accountInfo.getRateLimit().getPerMinute();
                    recommendedPollSeconds = accountInfo.getRecommendedPollSeconds();
                    logger.debug("Account rate limits: perDay={}, perMinute={}", perDayRateLimit, perMinuteRateLimit);
                    logger.debug("Recommended poll interval from account information: {} seconds",
                            recommendedPollSeconds);
                    int minimumSafeIntervalSeconds = minimumSafeIntervalSeconds();
                    if (minimumSafeIntervalSeconds > recommendedPollSeconds) {
                        recommendedPollSeconds = minimumSafeIntervalSeconds;
                        logger.info("Adjusted recommendedpoll interval based on daily rate limit: {} seconds",
                                recommendedPollSeconds);
                    }
                    checkPollInterval();
                } catch (JsonSyntaxException e) {
                    logger.debug("Exception parsing JSON response from API: {}", e.getMessage(), e);
                }
            } else if (statusCode == HttpStatus.UNAUTHORIZED_401 || statusCode == HttpStatus.FORBIDDEN_403) {
                updateStatus(ThingStatusDetail.CONFIGURATION_ERROR,
                        "Invalid API Key or unauthorized access (HTTP " + statusCode + ")");
            } else {
                logger.info("ThermoWorks Cloud API returned unexpected status code: {}", statusCode);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            logger.debug("Account information fetch interrupted, handler is shutting down");
        } catch (TimeoutException | ExecutionException e) {
            logger.debug("Communication error getting account information from Cloud: {}", e.getMessage(), e);
        }
    }

    private int minimumSafeIntervalSeconds() {
        // Use 10% headroom for daily limit and one spare request per minute for minute limit
        int byDay = (int) Math.ceil(86400.0 / (Math.max(1, perDayRateLimit) * 0.9));
        int byMinute = (int) Math.ceil(60.0 / Math.max(1, perMinuteRateLimit - 1));
        return Math.max(MINIMUM_REFRESH_INTERVAL, Math.max(byDay, byMinute));
    }

    private void checkPollInterval() {
        if (refreshIntervalSeconds < recommendedPollSeconds) {
            logger.info("Warning: Poll interval of {} seconds may exceed your account's daily rate limits of {}",
                    refreshIntervalSeconds, perDayRateLimit);
        }
    }

    public @Nullable String fetchCloudData(boolean isPoll) {
        if (numPollCyclesToWait > 0) {
            if (isPoll) {
                numPollCyclesToWait--; // a discovery scan must not consume a poll cycle
            }
            return null;
        }
        try {
            logger.debug("Fetching data for all devices...");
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
                    // Force a full fetch next time
                    eTag = null;
                }
                return cached;
            } else if (statusCode == HttpStatus.UNAUTHORIZED_401 || statusCode == HttpStatus.FORBIDDEN_403) {
                updateStatus(ThingStatusDetail.CONFIGURATION_ERROR,
                        "Invalid API Key or unauthorized access (HTTP " + statusCode + ")");
            } else if (statusCode == HttpStatus.TOO_MANY_REQUESTS_429) {
                logger.info("Rate limit reached (HTTP 429), wait Retry-After seconds before polling");
                String retryAfterStr = response.getHeaders().get("Retry-After");
                logger.debug("Retry poll after {} seconds", retryAfterStr);
                updateStatus(ThingStatusDetail.CONFIGURATION_ERROR,
                        "Poll rate exceeded, retry after " + retryAfterStr + " seconds");
                numPollCyclesToWait = calculatePollCyclesToWait(retryAfterStr);
            } else {
                logger.warn("ThermoWorks Cloud API returned unexpected status code: {}", statusCode);
                updateStatus(ThingStatus.OFFLINE, String.format("Unexpected HTTP status code received %d", statusCode));
            }
        } catch (InterruptedException e) {
            // stopPolling()/dispose() cancelled this poll; the handler is going away, so don't publish status
            Thread.currentThread().interrupt();
            logger.debug("Poll interrupted, handler is shutting down");
        } catch (TimeoutException | ExecutionException e) {
            logger.debug("Communication error with ThermoWorks Cloud: {}", e.getMessage(), e);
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
        logger.debug("Polling ThermoWorks Cloud API for device status...");
        try {
            if (!haveAccountInformation) {
                logger.debug("Retrieve account information before polling for device data");
                /*
                 * Best effort here, if an error occurs don't continue trying to fetch account information.
                 * Just use defaults for rate limits and recommended poll interval.
                 */
                fetchAccountInformation();
                haveAccountInformation = true;
            }
            String devices = fetchThermometerData();
            if (devices != null) {
                if (logger.isTraceEnabled()) {
                    logger.trace("Received device data: {}", devices);
                }
                handlePayload(devices);
            }
        } catch (RuntimeException e) {
            logger.warn("Exception polling ThermoWorks Cloud API: {}", e.getMessage(), e);
        }
    }

    private void handlePayload(@Nullable String jsonResponseBody) {
        logger.debug("Handling payload received from cloud API");
        ThermoworksResponseDTO response;
        try {
            response = gson.fromJson(jsonResponseBody, ThermoworksResponseDTO.class);
        } catch (JsonSyntaxException e) {
            logger.debug("Exception parsing JSON response from Cloud API: {}", e.getMessage(), e);
            return;
        }
        if (response == null || response.getDevices() == null) {
            logger.info("Payload is null or contains no devices");
            return;
        }

        for (ThermoworksDeviceDTO device : response.getDevices()) {
            if (device == null) {
                continue;
            }
            String serialNumber = device.getSerialNumber();
            if (serialNumber == null || serialNumber.isBlank()) {
                logger.warn("Device serial number is null or empty, cannot update device state");
                continue;
            }
            String model = device.getModel() != null ? device.getModel().toUpperCase(Locale.ROOT) : "";
            logger.debug("Handling device update for model <{}> with serial number {}", model, serialNumber);

            ThermoworksDeviceHandler handler = getDeviceHandler(serialNumber);
            if (handler != null) {
                logger.debug("Sending payload to thing handler for serial number {}", serialNumber);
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
                logger.debug("Found device handler for serialNumber: {}", serialNumber);
                return (ThermoworksDeviceHandler) thing.getHandler();
            }
        }
        return null;
    }

    private boolean serialNumberMatches(Thing thing, String normalizedSerial) {
        return thing.getConfiguration().get(CONFIG_SERIALNUMBER) instanceof String configured
                && normalizedSerial.equals(ThermoworksDeviceDTO.normalizeSerial(configured));
    }
}
