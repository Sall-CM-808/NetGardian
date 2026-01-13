module com.aurora.security {
    requires javafx.controls;
    requires javafx.fxml;
    requires com.google.gson;
    requires transitive javafx.graphics;

    opens com.aurora.security to javafx.fxml;
    opens com.aurora.security.ui to javafx.fxml;
    opens com.aurora.security.antivirus to com.google.gson;
    opens com.aurora.security.network to com.google.gson;
    exports com.aurora.security;
}