package net.rafalohaki.veloauth.config;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Declares the YAML keys of one configuration section, one key per record component and in
 * component order. {@link #section()} names the enclosing section for records that are loaded
 * from a top-level section. A record annotated with {@link #inline()} reads its keys from the
 * enclosing map instead of from a nested section of its own.
 */
@Retention(RetentionPolicy.RUNTIME)
@Target(ElementType.TYPE)
@interface YamlSection {

    String[] value();

    String section() default "";

    boolean inline() default false;
}
