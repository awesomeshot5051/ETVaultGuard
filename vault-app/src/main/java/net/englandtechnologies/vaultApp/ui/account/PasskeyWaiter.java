package net.englandtechnologies.vaultApp.ui.account;

import javafx.animation.KeyFrame;
import javafx.animation.Timeline;
import javafx.application.Platform;
import javafx.util.Duration;
import net.englandtechnologies.vaultApp.api.ApiException;

import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.function.Consumer;
import java.util.function.Predicate;
import java.util.function.Supplier;

/**
 * Asks the server every two seconds whether the person has finished in the browser. At most one request is in
 * flight, it stops by itself on success, failure or after the ceremony's lifetime, and {@link #stop()} ends it
 * at once (the dialog was closed). Callbacks run on the FX thread.
 *
 * @param <T> what the poll returns
 */
final class PasskeyWaiter<T> {

    private final Supplier<CompletableFuture<T>> poll;
    private final Predicate<T> finished;
    private final Consumer<T> onFinished;
    private final Consumer<Throwable> onError;
    private final Timeline timeline;
    private final long deadlineMillis;
    private boolean inFlight;
    private boolean stopped;

    PasskeyWaiter(Supplier<CompletableFuture<T>> poll, Predicate<T> finished, Consumer<T> onFinished,
                  Consumer<Throwable> onError, int lifetimeSeconds) {
        this.poll = poll;
        this.finished = finished;
        this.onFinished = onFinished;
        this.onError = onError;
        this.deadlineMillis = System.currentTimeMillis() + lifetimeSeconds * 1000L;
        this.timeline = new Timeline(new KeyFrame(Duration.seconds(2), e -> tick()));
        this.timeline.setCycleCount(Timeline.INDEFINITE);
    }

    void start() {
        timeline.play();
    }

    void stop() {
        stopped = true;
        timeline.stop();
    }

    private void tick() {
        if (stopped || inFlight) {
            return;
        }
        if (System.currentTimeMillis() > deadlineMillis) {
            stop();
            onError.accept(new ApiException(ApiException.Kind.INVALID_SESSION, "The passkey step timed out."));
            return;
        }
        inFlight = true;
        poll.get().whenComplete((value, error) -> Platform.runLater(() -> {
            inFlight = false;
            if (stopped) {
                return;
            }
            if (error != null) {
                stop();
                onError.accept(error instanceof CompletionException && error.getCause() != null ? error.getCause() : error);
            } else if (finished.test(value)) {
                stop();
                onFinished.accept(value);
            }
        }));
    }
}
